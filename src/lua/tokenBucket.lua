local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])

if not capacity or capacity <= 0 or not refill_rate or refill_rate <= 0 then
  return redis.error_reply('capacity and refill rate must be positive')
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

return { allowed, math.floor(tokens), retry_after_ms }
