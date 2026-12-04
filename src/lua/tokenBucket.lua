local base_capacity = tonumber(ARGV[1])
local base_refill_rate = tonumber(ARGV[2])

if not base_capacity or base_capacity <= 0 or not base_refill_rate or base_refill_rate <= 0 then
  return redis.error_reply('capacity and refill rate must be positive')
end

local anomaly_score = tonumber(redis.call('GET', KEYS[2])) or 0
local capacity = base_capacity
local refill_rate = base_refill_rate
if anomaly_score >= 10 then
  capacity = math.max(1, math.floor(base_capacity * 0.1))
  refill_rate = base_refill_rate * 0.1
elseif anomaly_score >= 5 then
  capacity = math.max(1, math.floor(base_capacity * 0.25))
  refill_rate = base_refill_rate * 0.25
end

local time = redis.call('TIME')
local now_ms = (tonumber(time[1]) * 1000) + math.floor(tonumber(time[2]) / 1000)
local state = redis.call('HMGET', KEYS[1], 'tokens', 'last_refill')
local tokens = tonumber(state[1]) or capacity
local last_refill = tonumber(state[2]) or now_ms

if now_ms > last_refill then
  tokens = math.min(capacity, tokens + ((now_ms - last_refill) / 1000) * refill_rate)
end
tokens = math.min(capacity, tokens)

local allowed = 0
local retry_after_ms = 0
if tokens >= 1 then
  tokens = tokens - 1
  allowed = 1
else
  retry_after_ms = math.ceil(((1 - tokens) / refill_rate) * 1000)
end

redis.call('HSET', KEYS[1], 'tokens', tokens, 'last_refill', now_ms)
local ttl_ms = math.ceil((capacity / refill_rate) * 1000) + 60000
redis.call('PEXPIRE', KEYS[1], ttl_ms)

return { allowed, math.floor(tokens), retry_after_ms, capacity, refill_rate, anomaly_score }
