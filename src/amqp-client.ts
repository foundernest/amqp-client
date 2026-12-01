import * as amqp from 'amqplib'
import { type AMQPClientLoggerInterface } from './amqp-client-logger.interface'
import { type AMQPClientInterface } from './amqp-client.interface'
import {
  type AMQPClientHealth,
  type AMQPMessage,
  type ClientOptions,
  type ConnectionOptions,
  type ConsumeOptions,
  type MessagePublishOptions,
} from './amqp-client.types'

export type AMQPClientArgs = ConnectionOptions & {
  logger?: AMQPClientLoggerInterface
}

type AMQPError = { code: number; message: string }

const DEFAULT_PREFETCH = 1

type ListenerRegistration = {
  onMessage: (msg: AMQPMessage<object>) => Promise<boolean>
  options?: ConsumeOptions
}

export class AMQPClient implements AMQPClientInterface {
  private connection: amqp.ChannelModel | null = null
  private producer: amqp.Channel | null = null
  private consumers: Map<string, amqp.Channel> = new Map<string, amqp.Channel>()
  private listeners: Map<string, ListenerRegistration> = new Map<string, ListenerRegistration>()
  private connected = false
  private isClosing = false
  private reconnectAttempts = 0
  private readonly options: ClientOptions
  private readonly logger: AMQPClientLoggerInterface

  constructor({ logger = console, ...options }: AMQPClientArgs) {
    // Define default options
    const defaultOptions = {
      reconnection: {
        initialDelay: 1000,
        maxDelay: 32000,
        maxAttempts: 50,
      },
    }
    this.options = {
      ...options,
      reconnection: {
        ...defaultOptions.reconnection,
        ...(options.reconnection ?? {}),
      },
      // This config must remain constant between all the services using the queue, that's why is constant.
      messageExpiration: {
        // Within 24 hours, a message has 3 attempts to be consumed. If not, it will be sent to the dead letter queue.
        // We have 30 days to analyze what's going on with the discarded message. If not, it will be discarded.
        queueTTL: 24 * 60 * 60 * 1000,
        deadLetterQueueTTL: 30 * 24 * 60 * 60 * 1000,
        defaultMaxRetries: 3,
      },
    }
    this.logger = logger
  }

  isConnected(): boolean {
    return this.connected
  }

  getHealth(): AMQPClientHealth {
    const expectedConsumers = this.listeners.size
    const activeConsumers = this.consumers.size

    return {
      connected: this.connected,
      expectedConsumers,
      activeConsumers,
      healthy: this.connected && activeConsumers >= expectedConsumers,
    }
  }

  private async connect(connectionName?: string, applicationName?: string): Promise<void> {
    const { host, port = 5672, username, password, vhost = '/' } = this.options
    const connectionString = `amqp://${username ? `${username}:${password}@` : ''}${host}:${port}/${vhost}`

    try {
      this.connection = await amqp.connect(connectionString, {
        clientProperties: {
          connection_name: connectionName,
          application: applicationName,
        },
      })

      this.reconnectAttempts = 0
      this.connected = true

      this.logger.info('📭️ Connected to AMQP broker.')

      this.connection.on('error', (err: Error): void => {
        this.connected = false
        this.logger.error('🚨 AMQP Connection Error:', err)
        if (this.isClosing) {
          return
        }
        this.reconnect(connectionName)
      })

      this.connection.on('close', (): void => {
        this.connected = false
        this.logger.warn('⚠️ AMQP Connection Closed')
        if (this.isClosing) {
          return
        }
        this.reconnect(connectionName)
      })
    } catch (error) {
      this.connected = false
      this.logger.error('🚨 Failed to connect to AMQP broker:', error)
      await this.reconnect(connectionName)
    }
  }

  private async reconnect(queueName?: string): Promise<void> {
    if (this.isClosing) {
      return
    }

    if (this.reconnectAttempts >= this.options.reconnection.maxAttempts) {
      this.logger.error('🚨 Max reconnection attempts reached. Giving up.')
      return
    }

    const delay = this.calculateBackoffDelay(this.reconnectAttempts)
    this.reconnectAttempts++

    this.logger.warn(`⚠️ Reconnecting (Attempt ${this.reconnectAttempts})`)

    return new Promise((resolve) => {
      setTimeout(async () => {
        try {
          await this.connect(queueName)
          await this.resubscribeListeners()
          resolve()
        } catch (err) {
          this.logger.error('🚨 Reconnection failed:', err)
          resolve()
        }
      }, delay)
    })
  }

  private calculateBackoffDelay(attempt: number): number {
    const exponentialDelay = Math.min(
      this.options.reconnection.maxDelay,
      this.options.reconnection.initialDelay * Math.pow(2, attempt)
    )
    return Math.ceil(exponentialDelay + Math.random() * 1000)
  }

  async close(): Promise<void> {
    // Disable reconnection so closing the connection below doesn't trigger the
    // 'close' handler into reconnecting in the background. close() is terminal.
    this.isClosing = true

    try {
      if (this.producer) {
        await this.producer.close()
        this.producer = null
      }
      this.logger.info('📪️ AMQP producer channel closed.')
    } catch (error) {
      this.logger.error('🚨 Error closing AMQP producer channel:', error)
    }
    try {
      if (this.consumers.size) {
        await Promise.all(Array.from(this.consumers.values()).map(async (channel) => channel.close()))
      }
      this.logger.info('📪️ AMQP consumer channels closed.')
    } catch (error) {
      this.logger.error('🚨 Error closing AMQP consumer channels:', error)
    }

    try {
      if (this.connection) {
        await this.connection.close()
      }
      this.logger.info('📪️ AMQP connection closed.')
    } catch (error) {
      this.logger.error('🚨 Error closing AMQP connection:', error)
    } finally {
      this.connection = null
      this.connected = false
      this.consumers.clear()
      this.listeners.clear()
    }
  }

  async sendMessage<T extends object>(
    queueName: string,
    message: T,
    { headers, correlationId, priority }: MessagePublishOptions = {}
  ): Promise<boolean> {
    try {
      if (!this.producer) {
        this.producer = await this.getProducerChannel(queueName)
      }
      this.logger.debug(`📨 Sending message to queue: ${queueName}`)

      return this.producer.sendToQueue(queueName, Buffer.from(JSON.stringify(message)), {
        headers,
        correlationId,
        priority,
        persistent: true,
        deliveryMode: 2,
        contentType: 'application/json',
        expiration: this.options.messageExpiration.queueTTL,
      })
    } catch (error) {
      this.logger.error(`💥 Failed sending message to queue: ${queueName}`, JSON.stringify(error, null, 2))
    }

    return false
  }

  async createListener<T extends object>(
    queueName: string,
    onMessage: (msg: AMQPMessage<T>) => Promise<boolean>,
    options?: ConsumeOptions
  ): Promise<void> {
    // amqplib reads a prefetch of 0 as "no limit", so a falsy or fractional value must not reach the channel.
    if (options?.prefetch !== undefined && (!Number.isInteger(options.prefetch) || options.prefetch < 1)) {
      throw new RangeError(`prefetch must be a positive integer, got ${options.prefetch}`)
    }

    await this.subscribe(queueName, onMessage, options)

    // Remember the registration only after a successful subscribe, so a failed
    // start doesn't leave a phantom listener that skews health or gets retried.
    this.listeners.set(queueName, {
      onMessage: onMessage as (msg: AMQPMessage<object>) => Promise<boolean>,
      options,
    })
  }

  private async resubscribeListeners(): Promise<void> {
    if (!this.connected || this.listeners.size === 0) {
      return
    }

    for (const [queueName, registration] of this.listeners) {
      await this.resubscribeListener(queueName, registration)
    }
  }

  private async resubscribeListener(queueName: string, registration: ListenerRegistration): Promise<void> {
    // A consumer channel that survived the reconnect is still live; don't duplicate it.
    if (this.consumers.has(queueName)) {
      return
    }

    try {
      await this.subscribe(queueName, registration.onMessage, registration.options)
      this.logger.info(`🔁 Re-subscribed consumer to queue: ${queueName}`)
    } catch (error) {
      this.logger.error(`💥 Failed to re-subscribe consumer to queue: ${queueName}`, error)
    }
  }

  // amqplib delivers a null message when the broker cancels the consumer, which happens when the queue
  // is deleted or re-declared under it. The channel stays open, so neither 'close' nor 'error' fires
  // and forgetConsumer is never reached: without this the listener goes silently deaf while getHealth
  // still counts it as active.
  private async handleConsumerCancelled(queueName: string, channel: amqp.Channel): Promise<void> {
    // close() cancels these consumers itself and tears the maps down after; resubscribing here would
    // outlive it and leave a live channel behind, so close() would stop being terminal.
    if (this.isClosing) {
      return
    }

    this.logger.warn(`⚠️ Consumer cancelled by the broker for queue: ${queueName}`)
    this.forgetConsumer(queueName, channel)
    await this.discardChannel(channel)

    const registration = this.listeners.get(queueName)
    if (!registration) {
      return
    }

    await this.resubscribeListener(queueName, registration)
  }

  private async subscribe<T extends object>(
    queueName: string,
    onMessage: (msg: AMQPMessage<T>) => Promise<boolean>,
    options?: ConsumeOptions
  ): Promise<void> {
    const channel = await this.getConsumerChannel({
      queueName,
      deadLetter: options?.deadLetter !== undefined ? options.deadLetter : true,
      prefetch: options?.prefetch ?? DEFAULT_PREFETCH,
    })

    this.logger.info(`📬️ Starting to consume messages from queue: ${queueName}`)
    await channel.consume(queueName, async (msg) => {
      if (!msg) {
        // amqplib does not await this callback, so anything that rejects here becomes an unhandled
        // rejection rather than an error the caller can act on.
        try {
          await this.handleConsumerCancelled(queueName, channel)
        } catch (error) {
          this.logger.error(`💥 Failed to handle the consumer cancellation for queue: ${queueName}`, error)
        }
        return
      }

      if (options?.correlationId && options.correlationId !== msg.properties.correlationId) {
        channel.nack(msg, false, true)
        return
      }

      try {
        const content: T = JSON.parse(msg.content.toString())
        const message: AMQPMessage<T> = {
          content,
          metadata: {
            headers: msg.properties.headers,
            correlationId: msg.properties.correlationId,
            redelivered: msg.fields.redelivered,
          },
        }

        const deathCount = msg.properties.headers?.['x-delivery-count'] || 0
        const attempts = deathCount + 1
        const result = await onMessage(message)

        if (!result) {
          const requeue = attempts <= this.options.messageExpiration.defaultMaxRetries
          channel.nack(msg, false, requeue)
          if (!requeue) {
            this.logger.warn(
              `⚠️ Message exceeded retry limit (${this.options.messageExpiration.defaultMaxRetries}) and will be moved to DLQ: ${queueName}.dlq`
            )
          }
        } else {
          channel.ack(msg)
          this.logger.debug(`✅ Message successfully processed`)
        }
      } catch (error) {
        this.logger.error('🚨 Message processing error:', error)
        channel.nack(msg, false, false)
      }
    })
  }

  private async getProducerChannel(queueName?: string): Promise<amqp.Channel> {
    this.logger.debug(`🗿 Creating new producer Channel`)
    if (!this.connection) {
      await this.connect(queueName)
    }

    let producer
    if (this.connection) {
      producer = await this.connection.createChannel()
      producer.on('error', (err: Error) => {
        this.logger.error('🚨 AMQP Channel Error:', err)
        this.producer = null
      })
      producer.on('close', () => {
        this.logger.warn('⚠️ AMQP Channel Closed')
        this.producer = null
      })
    }
    if (!producer) {
      throw new Error('💥 Channel is not available')
    }
    return producer
  }

  private async getConsumerChannel({
    queueName,
    deadLetter,
    prefetch,
  }: {
    queueName: string
    deadLetter: boolean
    prefetch: number
  }) {
    this.logger.debug(`🗿 Asserting queue ${queueName} ${deadLetter ? 'with dead letter queue' : ''}`)

    const channel = await this.createConsumerChannel(queueName, prefetch)
    const assertQueueOptions: amqp.Options.AssertQueue = {
      durable: true,
      exclusive: false,
      arguments: {
        'x-queue-type': 'quorum',
        // x-max-retries is ours and is enforced in the consumer; x-delivery-limit is RabbitMQ's and is
        // enforced by the broker. Both are needed: a consumer killed mid-message (OOM, eviction) never
        // reaches the nack that applies the first. Same source value so they cannot drift.
        'x-max-retries': this.options.messageExpiration.defaultMaxRetries,
        'x-delivery-limit': this.options.messageExpiration.defaultMaxRetries,
      },
    }

    const exchangeName = `${queueName}.dlx`
    const dlqName = `${queueName}.dlq`
    const routingKey = `${queueName}.dead`

    if (deadLetter) {
      assertQueueOptions.deadLetterExchange = exchangeName
      assertQueueOptions.deadLetterRoutingKey = routingKey
      assertQueueOptions.arguments = {
        ...assertQueueOptions.arguments,
        'x-dead-letter-exchange': exchangeName,
        'x-dead-letter-routing-key': routingKey,
      }
    }

    try {
      this.logger.debug(`🗿 Asserting queue "${queueName}"`)
      await this.bindQueueToChannel({
        channel,
        queueName,
        assertQueueOptions,
        deadLetter,
        exchangeName,
        dlqName,
        routingKey,
      })

      return channel
    } catch (error) {
      // PRECONDITION_FAILED ERROR | QUEUE EXISTS WITH DIFFERENT CONFIG
      if (this.isAmqpError(error) && error.code === 406) {
        this.logger.warn(`⚠️ Queue "${queueName}" exists with different arguments.`)

        // The 406 breaks the channel server-side; close it before replacing so
        // its 'close' handler can't later evict the replacement (same map key).
        await this.discardChannel(channel)

        try {
          const replacementChannel = await this.createConsumerChannel(queueName, prefetch)
          const queue = await replacementChannel.checkQueue(queueName)
          if (queue.messageCount === 0) {
            this.logger.info(`🔄 Queue "${queueName}" is empty. Recreating it with new arguments.`)
            await replacementChannel.deleteQueue(queueName)

            await this.bindQueueToChannel({
              channel: replacementChannel,
              queueName,
              assertQueueOptions,
              deadLetter,
              exchangeName,
              dlqName,
              routingKey,
            })
            return replacementChannel
          }

          this.logger.warn(`⚠️ Queue "${queueName}" has messages. Proceeding without re-declaring the queue.`)
          return replacementChannel
        } catch (checkError) {
          this.logger.error(`💥 Failed recreating queue "${queueName}":`, checkError)
          throw checkError
        }
      }

      throw error
    }
  }

  private async bindQueueToChannel({
    channel,
    queueName,
    assertQueueOptions,
    deadLetter,
    exchangeName,
    dlqName,
    routingKey,
  }: {
    channel: amqp.Channel
    queueName: string
    assertQueueOptions: amqp.Options.AssertQueue
    deadLetter: boolean
    exchangeName: string
    dlqName: string
    routingKey: string
  }) {
    await channel.assertQueue(queueName, assertQueueOptions)
    if (deadLetter) {
      this.logger.debug(`🗿 Asserting exchange "${exchangeName}"`)
      await channel.assertExchange(exchangeName, 'direct', {
        durable: true,
        autoDelete: false,
      })

      this.logger.debug(`🗿 Asserting and binding dead letter queue "${dlqName}"`)
      await channel.assertQueue(dlqName, {
        durable: true,
        arguments: {
          'x-queue-type': 'quorum',
          'x-message-ttl': this.options.messageExpiration.deadLetterQueueTTL,
        },
      })
      await channel.bindQueue(dlqName, exchangeName, routingKey)
    }
  }

  private async createConsumerChannel(queueName: string, prefetch?: number): Promise<amqp.Channel> {
    this.logger.debug(`🗿 Creating new consumer Channel for "${queueName}"`)
    if (!this.connection) {
      await this.connect(queueName)
    }

    let channel
    if (this.connection) {
      channel = await this.connection.createChannel()
      if (prefetch) {
        await channel.prefetch(prefetch)
      }
      const consumerChannel = channel
      consumerChannel.on('error', (err: Error) => {
        this.logger.error('🚨 AMQP Channel Error:', err)
        this.forgetConsumer(queueName, consumerChannel)
      })
      consumerChannel.on('close', () => {
        this.logger.warn('⚠️ AMQP Channel Closed')
        this.forgetConsumer(queueName, consumerChannel)
      })
      this.consumers.set(queueName, consumerChannel)
    }
    if (!channel) {
      throw new Error('💥 Channel is not available')
    }

    return channel
  }

  // Only drop the map entry if it still points to this channel. A stale channel
  // (e.g. the broken one from a 406 retry) must not evict its replacement.
  private forgetConsumer(queueName: string, channel: amqp.Channel): void {
    if (this.consumers.get(queueName) === channel) {
      this.consumers.delete(queueName)
    }
  }

  private async discardChannel(channel: amqp.Channel): Promise<void> {
    try {
      await channel.close()
    } catch (error) {
      this.logger.debug('🗑️ Ignoring error while discarding broken channel', error)
    }
  }

  private isAmqpError(error: unknown): error is AMQPError {
    return typeof error === 'object' && error !== null && 'code' in error
  }
}
