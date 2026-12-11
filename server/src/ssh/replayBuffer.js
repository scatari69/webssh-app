'use strict';

/**
 * Кольцевой буфер вывода PTY на время обрыва WebSocket.
 *
 * Хранит не более `maxBytes` последних байтов, пришедших от SSH-потока пока
 * клиент отключён. Когда буфер переполняется, старые порции отбрасываются с
 * головы, чтобы шумная команда вроде `cat` не исчерпала память процесса за
 * время grace-периода.
 */
class ReplayBuffer {
  constructor(maxBytes) {
    this.maxBytes = Math.max(0, Number(maxBytes) || 0);
    this.chunks = [];
    this.size = 0;
    this.truncated = false;
  }

  push(chunk) {
    if (this.maxBytes === 0 || !chunk || chunk.length === 0) return;

    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);

    if (buf.length >= this.maxBytes) {
      // Единственная порция уже не меньше потолка — оставляем её хвост.
      this.chunks = [Buffer.from(buf.subarray(buf.length - this.maxBytes))];
      this.size = this.maxBytes;
      this.truncated = true;
      return;
    }

    this.chunks.push(buf);
    this.size += buf.length;

    while (this.size > this.maxBytes) {
      const overflow = this.size - this.maxBytes;
      const head = this.chunks[0];
      if (head.length <= overflow) {
        this.chunks.shift();
        this.size -= head.length;
      } else {
        this.chunks[0] = head.subarray(overflow);
        this.size -= overflow;
      }
      this.truncated = true;
    }
  }

  /** Забирает накопленные порции в хронологическом порядке и очищает буфер. */
  drain() {
    const out = this.chunks;
    this.chunks = [];
    this.size = 0;
    this.truncated = false;
    return out;
  }

  clear() {
    this.chunks = [];
    this.size = 0;
    this.truncated = false;
  }
}

module.exports = { ReplayBuffer };
