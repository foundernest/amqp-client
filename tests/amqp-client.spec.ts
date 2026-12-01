import { describe, it, beforeEach, beforeAll, expect, vi, Mock, afterEach } from 'vitest'
vi.mock('amqplib')

import { connect } from 'amqplib'
import { AMQPClient } from '../src'
import { AMQPClientLoggerInterface } from '../src'

// Mock definitions
const mockConnection = {
  createChannel: vi.fn(),
  on: vi.fn(),
  close: vi.fn(),
}

const mockChannel = {
  assertQueue: vi.fn(),
  sendToQueue: vi.fn(),
  consume: vi.fn(),
  prefetch: vi.fn(),
  close: vi.fn(),
  ack: vi.fn(),
  nack: vi.fn(),
  assertExchange: vi.fn(),
  bindQueue: vi.fn(),
  checkQueue: vi.fn(),
  deleteQueue: vi.fn(),
  on: vi.fn(),
}

const defaultClientOptions = {
  host: 'localhost',
  username: 'guest',
  password: 'guest',
  port: 1234,
  vhost: 'test',
}

const generateClient = (options = {}, logger?: AMQPClientLoggerInterface) => {
  return new AMQPClient({
    ...defaultClientOptions,
    ...options,
    logger: logger || console,
  })
}

let connectMock: Mock
const onMessageMock = vi.fn()

beforeAll(() => {
  connectMock = connect as Mock
})

beforeEach(() => {
  vi.clearAllMocks()
  connectMock.mockResolvedValue(mockConnection)
  mockConnection.createChannel.mockResolvedValue(mockChannel)
})

afterEach(() => {
  vi.clearAllMocks()
})

describe('AMQPClient', () => {
  describe('When sending a message', () => {
    let client: AMQPClient
    beforeEach(async () => {
      client = generateClient()
      await client.sendMessage('test-queue', { key: 'value' })
    })

    it('should create a connection with correct parameters', () => {
      expect(connectMock).toHaveBeenCalledWith('amqp://guest:guest@localhost:1234/test', {
        clientProperties: {
          application: undefined,
          connection_name: 'test-queue',
        },
      })
    })

    it('should create a producer channel', () => {
      expect(mockConnection.createChannel).toHaveBeenCalled()
      expect(mockChannel.on).toHaveBeenCalledWith('error', expect.any(Function))
      expect(mockChannel.on).toHaveBeenCalledWith('close', expect.any(Function))
    })

    it('should send message to the queue with correct options', () => {
      expect(mockChannel.sendToQueue).toHaveBeenCalledWith(
        'test-queue',
        Buffer.from(JSON.stringify({ key: 'value' })),
        expect.objectContaining({
          contentType: 'application/json',
          persistent: true,
          deliveryMode: 2,
          expiration: 86400000, // 24 hours in milliseconds
        })
      )
    })

    it('should send messages with the specified priority', async () => {
      const client = generateClient()
      await client.sendMessage('test-queue', { key: 'value' }, { priority: 8 })

      expect(mockChannel.sendToQueue).toHaveBeenCalledWith(
        'test-queue',
        Buffer.from(JSON.stringify({ key: 'value' })),
        expect.objectContaining({
          priority: 8,
        })
      )
    })

    it('should log that the message was sent', () => {
      // If using a custom logger, you can check logger.info was called with correct message
    })
  })

  describe('When creating a listener', () => {
    let client: AMQPClient
    beforeEach(async () => {
      onMessageMock.mockResolvedValue(true)
      client = generateClient()
      await client.createListener('test-queue', onMessageMock)
    })

    it('should create a consumer channel', () => {
      expect(mockConnection.createChannel).toHaveBeenCalled()
      expect(mockChannel.prefetch).toHaveBeenCalledWith(1)
      expect(mockChannel.on).toHaveBeenCalledWith('error', expect.any(Function))
      expect(mockChannel.on).toHaveBeenCalledWith('close', expect.any(Function))
    })

    it('gives the broker the same redelivery cap the consumer enforces', () => {
      const args = mockChannel.assertQueue.mock.calls[0][1].arguments

      expect(args['x-delivery-limit']).toBe(args['x-max-retries'])
    })

    it('does not cap redeliveries on the dead letter queue, which has nowhere to forward to', () => {
      const dlqCall = mockChannel.assertQueue.mock.calls.find((call: unknown[]) => call[0] === 'test-queue.dlq')

      expect(dlqCall).toBeDefined()
      expect(dlqCall![1].arguments).not.toHaveProperty('x-delivery-limit')
    })

    it('should assert the queue with correct options', () => {
      expect(mockChannel.assertQueue).toHaveBeenCalledWith('test-queue', {
        durable: true,
        exclusive: false,
        arguments: {
          'x-queue-type': 'quorum',
          'x-max-retries': 3,
          'x-delivery-limit': 3,
          'x-dead-letter-exchange': 'test-queue.dlx',
          'x-dead-letter-routing-key': 'test-queue.dead',
        },
        deadLetterExchange: 'test-queue.dlx',
        deadLetterRoutingKey: 'test-queue.dead',
      })
    })

    it('should consume messages from the queue', () => {
      expect(mockChannel.consume).toHaveBeenCalledWith('test-queue', expect.any(Function))
    })

    describe('and a message is received', () => {
      const mockMsg = {
        content: Buffer.from(JSON.stringify({ key: 'value' })),
        properties: { headers: {}, correlationId: null },
        fields: { redelivered: false },
      }

      beforeEach(async () => {
        const consumeCallback = mockChannel.consume.mock.calls[0][1]
        await consumeCallback(mockMsg)
      })

      it('should call the onMessage handler with correct message', () => {
        expect(onMessageMock).toHaveBeenCalledWith({
          content: { key: 'value' },
          metadata: {
            headers: {},
            correlationId: null,
            redelivered: false,
          },
        })
      })

      it('should acknowledge the message', () => {
        expect(mockChannel.ack).toHaveBeenCalledWith(mockMsg)
      })
    })

    describe('and message processing fails', () => {
      beforeEach(async () => {
        onMessageMock.mockResolvedValue(false)
        const consumeCallback = mockChannel.consume.mock.calls[0][1]
        await consumeCallback({
          content: Buffer.from(JSON.stringify({ key: 'value' })),
          properties: { headers: {}, correlationId: null },
          fields: { redelivered: false },
        })
      })

      it('should nack the message and requeue it', () => {
        expect(mockChannel.nack).toHaveBeenCalledWith(expect.any(Object), false, true)
      })
    })

    describe('and processing throws an error', () => {
      beforeEach(async () => {
        onMessageMock.mockRejectedValue(new Error('Processing error'))
        const consumeCallback = mockChannel.consume.mock.calls[0][1]
        await consumeCallback({
          content: Buffer.from(JSON.stringify({ key: 'value' })),
          properties: { headers: {}, correlationId: null },
          fields: { redelivered: false },
        })
      })

      it('should nack the message without requeuing', () => {
        expect(mockChannel.nack).toHaveBeenCalledWith(expect.any(Object), false, false)
      })
    })

    describe('and the channel emits an error', () => {
      it('should remove the consumer channel from consumers map', async () => {
        // Since we cannot access private properties, we can check if the client can create a new listener
        mockConnection.createChannel.mockResolvedValueOnce({
          ...mockChannel,
          consume: vi.fn(),
        })
        onMessageMock.mockClear()
        await client.createListener('test-queue', onMessageMock)

        expect(mockConnection.createChannel).toHaveBeenCalledTimes(2)
        expect(mockChannel.consume).toHaveBeenCalled()
      })
    })
  })

  describe('When closing the client', () => {
    let client: AMQPClient
    beforeEach(async () => {
      client = generateClient()
      await client.sendMessage('test-queue', { key: 'value' })
      await client.createListener('test-queue', onMessageMock)
    })

    it('should close producer and consumer channels, and the connection', async () => {
      await client.close()

      expect(mockChannel.close).toHaveBeenCalledTimes(2) // producer and consumer channels
      expect(mockConnection.close).toHaveBeenCalled()
    })

    it('should handle errors during close operations gracefully', async () => {
      mockChannel.close.mockRejectedValueOnce(new Error('Channel close error'))
      mockConnection.close.mockRejectedValueOnce(new Error('Connection close error'))

      await client.close()

      // Errors are logged, but close operation continues
      // Assuming logger.error is called appropriately
    })
  })

  describe('Reconnection logic', () => {
    it('should attempt to reconnect on connection error', async () => {
      connectMock.mockRejectedValueOnce(new Error('Connection failed')).mockResolvedValue(mockConnection)

      const client = generateClient()
      await client.sendMessage('test-queue', { key: 'value' })

      expect(connectMock).toHaveBeenCalledTimes(2)
      expect(mockChannel.sendToQueue).toHaveBeenCalled()
    })

    it('should attempt the specified number of reconnection attempts', async () => {
      connectMock.mockRejectedValue(new Error('Connection failed'))
      const client = generateClient({
        reconnection: {
          initialDelay: 1,
          maxDelay: 10,
          maxAttempts: 5,
        },
      })

      await client.sendMessage('test-queue', { key: 'value' })

      // By default, maxAttempts is 5, plus the initial attempt
      expect(connectMock).toHaveBeenCalledTimes(6)
    }, 50000)
  })

  describe('When a listener sets a prefetch', () => {
    it('should limit the consumer channel to that many unacknowledged messages', async () => {
      const client = generateClient()

      await client.createListener('test-queue', onMessageMock, { prefetch: 10 })

      expect(mockChannel.prefetch).toHaveBeenCalledWith(10)
    })

    it('should handle that many messages at once', async () => {
      const client = generateClient()
      const pending: Array<() => void> = []
      const onSlowMessage = vi.fn(() => new Promise<boolean>((resolve) => pending.push(() => resolve(true))))
      await client.createListener('test-queue', onSlowMessage, { prefetch: 2 })
      const consumeHandler = mockChannel.consume.mock.calls[0][1]
      const delivery = { content: Buffer.from('{}'), properties: { headers: {} }, fields: { redelivered: false } }

      consumeHandler(delivery)
      consumeHandler(delivery)
      await vi.waitFor(() => expect(onSlowMessage).toHaveBeenCalledTimes(2))

      expect(mockChannel.ack).not.toHaveBeenCalled()
      pending.forEach((resolve) => resolve())
      await vi.waitFor(() => expect(mockChannel.ack).toHaveBeenCalledTimes(2))
    })

    it.each([0, -1, 1.5])('should reject a prefetch of %s without subscribing', async (prefetch) => {
      const client = generateClient()

      await expect(client.createListener('test-queue', onMessageMock, { prefetch })).rejects.toThrow(RangeError)
      expect(mockChannel.consume).not.toHaveBeenCalled()
    })

    it('should keep the prefetch when it re-subscribes after reconnect', async () => {
      vi.useFakeTimers()
      const getHandler = (mock: Mock, event: string) => mock.mock.calls.find(([name]) => name === event)?.[1]
      const client = generateClient({ reconnection: { initialDelay: 1, maxDelay: 2, maxAttempts: 5 } })
      await client.createListener('test-queue', onMessageMock, { prefetch: 10 })
      mockChannel.prefetch.mockClear()

      getHandler(mockChannel.on as Mock, 'close')()
      getHandler(mockConnection.on as Mock, 'close')()
      await vi.advanceTimersByTimeAsync(1100)

      expect(mockChannel.prefetch).toHaveBeenCalledWith(10)
      vi.useRealTimers()
    })
  })

  describe('When using correlation IDs', () => {
    let client: AMQPClient
    beforeEach(async () => {
      client = generateClient()
      await client.sendMessage('test-queue', { key: 'value' }, { correlationId: '123' })
    })

    it('should send messages with the specified correlation ID', () => {
      expect(mockChannel.sendToQueue).toHaveBeenCalledWith(
        'test-queue',
        Buffer.from(JSON.stringify({ key: 'value' })),
        expect.objectContaining({
          correlationId: '123',
        })
      )
    })

    it('should only process messages with matching correlation ID', async () => {
      await client.createListener('test-queue', onMessageMock, { correlationId: '123' })

      const matchingMsg = {
        content: Buffer.from(JSON.stringify({ key: 'value' })),
        properties: { headers: {}, correlationId: '123' },
        fields: { redelivered: false },
      }
      const nonMatchingMsg = {
        content: Buffer.from(JSON.stringify({ key: 'value' })),
        properties: { headers: {}, correlationId: '456' },
        fields: { redelivered: false },
      }

      const consumeCallback = mockChannel.consume.mock.calls[0][1]
      await consumeCallback(nonMatchingMsg)
      expect(mockChannel.nack).toHaveBeenCalledWith(nonMatchingMsg, false, true)

      await consumeCallback(matchingMsg)
      expect(onMessageMock).toHaveBeenCalledWith({
        content: { key: 'value' },
        metadata: {
          headers: {},
          correlationId: '123',
          redelivered: false,
        },
      })
      expect(mockChannel.ack).toHaveBeenCalledWith(matchingMsg)
    })
  })

  describe('When dealing with message retries and dead-lettering', () => {
    let client: AMQPClient
    beforeEach(async () => {
      client = generateClient()
      await client.createListener('test-queue', onMessageMock)
    })

    it('should move message to DLQ after max retries', async () => {
      const mockMsg = {
        content: Buffer.from(JSON.stringify({ key: 'value' })),
        properties: {
          headers: { 'x-delivery-count': 3 },
          correlationId: null,
        },
        fields: { redelivered: false },
      }

      onMessageMock.mockResolvedValue(false)

      const consumeCallback = mockChannel.consume.mock.calls[0][1]
      await consumeCallback(mockMsg)

      expect(mockChannel.nack).toHaveBeenCalledWith(mockMsg, false, false)
      // Additionally, you can check if the logger warns about moving to DLQ
    })
  })

  describe('When the broker cancels a consumer', () => {
    let client: AMQPClient
    let cancel: () => Promise<void>

    beforeEach(async () => {
      onMessageMock.mockResolvedValue(true)
      client = generateClient()
      await client.createListener('test-queue', onMessageMock)

      const consumeCallback = mockChannel.consume.mock.calls[0][1]
      cancel = () => consumeCallback(null)
    })

    it('subscribes again so the listener does not go deaf', async () => {
      await cancel()

      expect(mockChannel.consume).toHaveBeenCalledTimes(2)
      expect(mockChannel.consume).toHaveBeenLastCalledWith('test-queue', expect.any(Function))
    })

    it('does not resubscribe when the cancellation arrives during close, so close stays terminal', async () => {
      mockChannel.close.mockImplementationOnce(async () => {
        await cancel()
      })

      await client.close()

      expect(mockChannel.consume).toHaveBeenCalledTimes(1)
    })

    it('never rejects out of the consume callback, which amqplib does not await', async () => {
      const throwingLogger = {
        ...console,
        warn: () => {
          throw new Error('logger blew up')
        },
      }
      const clientWithBadLogger = generateClient({}, throwingLogger)
      await clientWithBadLogger.createListener('test-queue', onMessageMock)
      const cancelOnBadLogger = mockChannel.consume.mock.calls.at(-1)![1]

      await expect(cancelOnBadLogger(null)).resolves.toBeUndefined()
    })

    it('closes the cancelled channel instead of leaving it open', async () => {
      await cancel()

      expect(mockChannel.close).toHaveBeenCalled()
    })

    it('reports the consumer as active again once it has resubscribed', async () => {
      await cancel()

      expect(client.getHealth()).toMatchObject({ expectedConsumers: 1, activeConsumers: 1, healthy: true })
    })

    it('swallows a failed resubscribe and keeps the registration for the next reconnect', async () => {
      mockChannel.assertQueue.mockRejectedValueOnce(new Error('broker gone'))

      await expect(cancel()).resolves.toBeUndefined()
      expect(client.getHealth()).toMatchObject({ expectedConsumers: 1 })

      // clearAllMocks resets calls but not queued implementations, so an unconsumed
      // mockRejectedValueOnce would surface in an unrelated test.
      mockChannel.assertQueue.mockReset()
    })
  })

  describe('When a queue exists with different arguments', () => {
    it('should handle PRECONDITION_FAILED error and recreate the queue if empty', async () => {
      const client = generateClient()
      mockChannel.assertQueue.mockRejectedValueOnce({ code: 406 })
      mockChannel.checkQueue.mockResolvedValueOnce({ messageCount: 0 })
      mockChannel.deleteQueue.mockResolvedValueOnce({})
      mockChannel.assertQueue.mockResolvedValueOnce({})

      await client.createListener('test-queue', onMessageMock, { deadLetter: false })

      expect(mockChannel.checkQueue).toHaveBeenCalledWith('test-queue')
      expect(mockChannel.deleteQueue).toHaveBeenCalledWith('test-queue')
      expect(mockChannel.assertQueue).toHaveBeenCalledTimes(2) // Initial call and after deletion
    })

    it('should proceed without re-declaring the queue if it has messages', async () => {
      const client = generateClient()
      mockChannel.assertQueue.mockRejectedValueOnce({ code: 406 })
      mockChannel.checkQueue.mockResolvedValueOnce({ messageCount: 5 })

      await client.createListener('test-queue', onMessageMock, { deadLetter: false })

      expect(mockChannel.checkQueue).toHaveBeenCalledWith('test-queue')
      expect(mockChannel.deleteQueue).not.toHaveBeenCalled()
    })
  })

  describe('When providing custom headers', () => {
    it('should send messages with the specified headers', async () => {
      const client = generateClient()
      await client.sendMessage('test-queue', { key: 'value' }, { headers: { 'custom-header': 'header-value' } })

      expect(mockChannel.sendToQueue).toHaveBeenCalledWith(
        'test-queue',
        Buffer.from(JSON.stringify({ key: 'value' })),
        expect.objectContaining({
          headers: { 'custom-header': 'header-value' },
        })
      )
    })

    it('should expose headers in the onMessage handler', async () => {
      const client = generateClient()
      await client.createListener('test-queue', onMessageMock)

      const mockMsg = {
        content: Buffer.from(JSON.stringify({ key: 'value' })),
        properties: {
          headers: { 'custom-header': 'header-value' },
          correlationId: null,
        },
        fields: { redelivered: false },
      }

      const consumeCallback = mockChannel.consume.mock.calls[0][1]
      await consumeCallback(mockMsg)

      expect(onMessageMock).toHaveBeenCalledWith({
        content: { key: 'value' },
        metadata: {
          headers: { 'custom-header': 'header-value' },
          correlationId: null,
          redelivered: false,
        },
      })
    })
  })

  describe('When a message has no content', () => {
    it('should return early in the consumer callback', async () => {
      const client = generateClient()
      await client.createListener('test-queue', onMessageMock)

      const consumeCallback = mockChannel.consume.mock.calls[0][1]
      await consumeCallback(null)

      expect(onMessageMock).not.toHaveBeenCalled()
    })
  })

  describe('When message content cannot be parsed as JSON', () => {
    it('should catch the error and nack the message without requeuing', async () => {
      const client = generateClient()
      await client.createListener('test-queue', onMessageMock)

      const mockMsg = {
        content: Buffer.from('invalid json'),
        properties: { headers: {}, correlationId: null },
        fields: { redelivered: false },
      }

      const consumeCallback = mockChannel.consume.mock.calls[0][1]
      await consumeCallback(mockMsg)

      expect(mockChannel.nack).toHaveBeenCalledWith(mockMsg, false, false)
    })
  })

  describe('Re-subscription after reconnect', () => {
    const getHandler = (mock: Mock, event: string) => mock.mock.calls.find(([name]) => name === event)?.[1]

    // The reconnect backoff adds up to 1s of jitter, so drive it with fake timers.
    beforeEach(() => vi.useFakeTimers())
    afterEach(() => vi.useRealTimers())

    it('re-establishes consumers when the connection drops and recovers', async () => {
      const client = generateClient({ reconnection: { initialDelay: 1, maxDelay: 2, maxAttempts: 5 } })
      onMessageMock.mockResolvedValue(true)
      await client.createListener('test-queue', onMessageMock)

      expect(mockChannel.consume).toHaveBeenCalledTimes(1)
      expect(client.getHealth().activeConsumers).toBe(1)

      // Simulate the consumer channel and then the connection dropping.
      getHandler(mockChannel.on as Mock, 'close')()
      getHandler(mockConnection.on as Mock, 'close')()

      // Flush the backoff timer so reconnect + re-subscribe run.
      await vi.advanceTimersByTimeAsync(1100)

      expect(mockChannel.consume).toHaveBeenCalledTimes(2)
      expect(client.isConnected()).toBe(true)
      expect(client.getHealth().healthy).toBe(true)
    })

    it('does not duplicate a consumer that survived the reconnect', async () => {
      const client = generateClient({ reconnection: { initialDelay: 1, maxDelay: 2, maxAttempts: 5 } })
      onMessageMock.mockResolvedValue(true)
      await client.createListener('test-queue', onMessageMock)

      // Connection blips but the consumer channel stayed alive (still tracked).
      getHandler(mockConnection.on as Mock, 'close')()
      await vi.advanceTimersByTimeAsync(1100)

      expect(mockChannel.consume).toHaveBeenCalledTimes(1)
    })
  })

  describe('Health reporting', () => {
    const getHandler = (mock: Mock, event: string) => mock.mock.calls.find(([name]) => name === event)?.[1]

    it('reports unhealthy before connecting', () => {
      const client = generateClient()

      expect(client.isConnected()).toBe(false)
      expect(client.getHealth()).toEqual({
        connected: false,
        expectedConsumers: 0,
        activeConsumers: 0,
        healthy: false,
      })
    })

    it('reports healthy once a listener is consuming', async () => {
      const client = generateClient()
      onMessageMock.mockResolvedValue(true)
      await client.createListener('test-queue', onMessageMock)

      expect(client.getHealth()).toEqual({
        connected: true,
        expectedConsumers: 1,
        activeConsumers: 1,
        healthy: true,
      })
    })

    it('reports unhealthy when an expected consumer is missing after a drop', async () => {
      const client = generateClient()
      onMessageMock.mockResolvedValue(true)
      await client.createListener('test-queue', onMessageMock)

      getHandler(mockChannel.on as Mock, 'close')()

      const health = client.getHealth()
      expect(health.expectedConsumers).toBe(1)
      expect(health.activeConsumers).toBe(0)
      expect(health.healthy).toBe(false)
    })
  })

  describe('Graceful close', () => {
    const getHandler = (mock: Mock, event: string) => mock.mock.calls.find(([name]) => name === event)?.[1]

    beforeEach(() => vi.useFakeTimers())
    afterEach(() => vi.useRealTimers())

    it('does not reconnect after an intentional close()', async () => {
      const client = generateClient({ reconnection: { initialDelay: 1, maxDelay: 2, maxAttempts: 5 } })
      onMessageMock.mockResolvedValue(true)
      await client.createListener('test-queue', onMessageMock)

      const connectionClose = getHandler(mockConnection.on as Mock, 'close')
      await client.close()
      const connectsAfterClose = connectMock.mock.calls.length

      // A late broker 'close' event must not trigger a background reconnect.
      connectionClose()
      await vi.advanceTimersByTimeAsync(1100)

      expect(connectMock.mock.calls.length).toBe(connectsAfterClose)
      expect(client.isConnected()).toBe(false)
    })
  })

  describe('Listener registration resilience', () => {
    it('does not record a listener when the initial subscribe fails', async () => {
      const client = generateClient()
      mockConnection.createChannel.mockRejectedValueOnce(new Error('channel boom'))

      await expect(client.createListener('test-queue', onMessageMock)).rejects.toThrow('channel boom')
      expect(client.getHealth().expectedConsumers).toBe(0)
    })
  })

  describe('Recreating a queue with different arguments (406)', () => {
    const getHandler = (mock: Mock, event: string) => mock.mock.calls.find(([name]) => name === event)?.[1]

    it('closes the broken channel and keeps the replacement as the active consumer', async () => {
      const brokenChannel = {
        ...mockChannel,
        on: vi.fn(),
        close: vi.fn(),
        assertQueue: vi.fn().mockRejectedValueOnce({ code: 406 }),
      }
      const freshChannel = {
        ...mockChannel,
        on: vi.fn(),
        close: vi.fn(),
        consume: vi.fn(),
        checkQueue: vi.fn().mockResolvedValue({ messageCount: 0 }),
        assertQueue: vi.fn().mockResolvedValue({}),
        deleteQueue: vi.fn().mockResolvedValue({}),
      }
      mockConnection.createChannel.mockResolvedValueOnce(brokenChannel).mockResolvedValueOnce(freshChannel)

      const client = generateClient()
      onMessageMock.mockResolvedValue(true)
      await client.createListener('test-queue', onMessageMock, { deadLetter: false })

      expect(brokenChannel.close).toHaveBeenCalled()
      expect(freshChannel.consume).toHaveBeenCalledWith('test-queue', expect.any(Function))
      expect(client.getHealth().activeConsumers).toBe(1)

      // A late 'close' from the stale broken channel must not evict the replacement.
      getHandler(brokenChannel.on as Mock, 'close')()
      expect(client.getHealth().activeConsumers).toBe(1)
    })
  })
})
