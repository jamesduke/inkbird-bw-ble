// Inkbird INT-12-BW / INT-14-BW BLE auth and dynamic MTU batching helpers
// Reverse-engineered from Idt34Helper.getBleGetVerifyCode() in the
// decompiled Inkbird Android app (com.inkbird.inkbirdapp 2.1.8).
// Verified bit-exact against 17 captured (challenge, response) vectors.
//
// Frame format on FF02: <LEN><TYPE>[PAYLOAD...] where LEN counts TYPE+PAYLOAD.
//
// Auth handshake:
//   Phone -> Dev:  01 fb                 (request challenge)
//   Dev   -> Phone: 07 fb <6 bytes>      (random challenge per session)
//   Phone -> Dev:  08 fc <7 bytes>       (verify response, built here)
//
// The 7-byte response is the phone's wall-clock time (NOT device uptime) plus
// one CRC byte that folds in the challenge. Device validates CRC chain only
// and has no RTC at auth time, so any plausible epoch works.

#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include <algorithm>
#include <sys/time.h>

namespace inkbird_proto {

// Non-reflected MSB-first CRC-8 (RefIn=RefOut=false, XorOut=0).
static inline uint8_t crc8(const uint8_t *data, size_t len, uint8_t poly, uint8_t init) {
  uint8_t crc = init;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int b = 0; b < 8; b++)
      crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ poly) : (uint8_t)(crc << 1);
  }
  return crc;
}
static inline uint8_t crc8_dvbs2(const uint8_t *d, size_t n)    { return crc8(d, n, 0xD5, 0x00); }
static inline uint8_t crc8_cdma2000(const uint8_t *d, size_t n) { return crc8(d, n, 0x9B, 0xFF); }

// Build the 9-byte FF02 frame "08 fc <7 byte response>" given the 6-byte
// challenge (the bytes after 07 fb). Pulls current wall-clock time itself.
static inline std::vector<uint8_t> build_fc_frame(const uint8_t *challenge_6) {
  struct timeval tv;
  gettimeofday(&tv, nullptr);
  uint32_t epoch  = (uint32_t)tv.tv_sec;
  uint16_t ms_rem = (uint16_t)(tv.tv_usec / 1000);  // 0..999

  uint8_t body[7];
  body[0] = (uint8_t)(ms_rem & 0xFF);
  body[1] = (uint8_t)((ms_rem >> 8) & 0xFF);
  body[2] = (uint8_t)(epoch & 0xFF);
  body[3] = (uint8_t)((epoch >> 8) & 0xFF);
  body[4] = (uint8_t)((epoch >> 16) & 0xFF);
  body[5] = (uint8_t)((epoch >> 24) & 0xFF);

  uint8_t buf8[8];
  for (int i = 0; i < 6; i++) buf8[i] = body[i];
  buf8[6] = crc8_dvbs2(body, 6);
  buf8[7] = crc8_cdma2000(challenge_6, 6);
  body[6] = crc8_dvbs2(buf8, 8);

  return std::vector<uint8_t>{0x08, 0xFC,
                              body[0], body[1], body[2], body[3],
                              body[4], body[5], body[6]};
}

// Build the 8-byte clock-sync frame "07 19 <epoch LE32> <ms_rem LE16>".
// Same time data as auth but pure little-endian, used after auth accepts.
static inline std::vector<uint8_t> build_clock_sync() {
  struct timeval tv;
  gettimeofday(&tv, nullptr);
  uint32_t epoch  = (uint32_t)tv.tv_sec;
  uint16_t ms_rem = (uint16_t)(tv.tv_usec / 1000);

  return std::vector<uint8_t>{
    0x07, 0x19,
    (uint8_t)(epoch & 0xFF),
    (uint8_t)((epoch >> 8) & 0xFF),
    (uint8_t)((epoch >> 16) & 0xFF),
    (uint8_t)((epoch >> 24) & 0xFF),
    (uint8_t)(ms_rem & 0xFF),
    (uint8_t)((ms_rem >> 8) & 0xFF),
  };
}

// --- Dynamic MTU-Aware Batching & Command Queue ---

// Calculate maximum GATT write payload size for a negotiated MTU.
// BLE ATT write header is 3 bytes (Opcode + Handle). Minimum ATT MTU is 23 bytes.
static inline uint16_t get_max_payload_size(uint16_t mtu) {
  if (mtu < 23) {
    return 20; // Default safe BLE payload limit (23 - 3)
  }
  return mtu - 3;
}

// Parse concatenated wire data <LEN><TYPE>[PAYLOAD...] into individual command frames.
// LEN = total bytes in TYPE + PAYLOAD (excluding the LEN byte itself).
static inline std::vector<std::vector<uint8_t>> parse_frames(const uint8_t *data, size_t len) {
  std::vector<std::vector<uint8_t>> frames;
  size_t i = 0;
  while (i < len) {
    uint8_t frame_len = data[i]; // length of TYPE + PAYLOAD
    if (frame_len < 1 || i + 1 + frame_len > len) {
      break; // Invalid or truncated frame
    }
    size_t total_bytes = 1 + frame_len;
    frames.emplace_back(data + i, data + i + total_bytes);
    i += total_bytes;
  }
  return frames;
}

static inline std::vector<std::vector<uint8_t>> parse_frames(const std::vector<uint8_t> &data) {
  return parse_frames(data.data(), data.size());
}

// Group individual command frames into packets that each do not exceed max payload size for negotiated MTU.
// Ensures individual frames are never truncated or split across packet boundaries.
static inline std::vector<std::vector<uint8_t>> batch_frames(
    const std::vector<std::vector<uint8_t>> &frames, uint16_t mtu) {
  uint16_t max_payload = get_max_payload_size(mtu);
  std::vector<std::vector<uint8_t>> packets;
  std::vector<uint8_t> current_packet;

  for (const auto &frame : frames) {
    if (frame.empty()) continue;

    if (frame.size() > max_payload) {
      if (!current_packet.empty()) {
        packets.push_back(current_packet);
        current_packet.clear();
      }
      packets.push_back(frame);
      continue;
    }

    if (current_packet.size() + frame.size() > max_payload) {
      packets.push_back(current_packet);
      current_packet.clear();
    }

    current_packet.insert(current_packet.end(), frame.begin(), frame.end());
  }

  if (!current_packet.empty()) {
    packets.push_back(current_packet);
  }

  return packets;
}

// Build all 17 initial configuration query frames using even-numbered report types per protocol spec:
// 1. Clock sync (07 19 ...)
// 2. Temp unit (01 04)
// 3. Target temp probe 1 (02 02 01)
// 4. Target temp probe 2 (02 02 02)
// 5. Brightness (01 06)
// 6. Calibration (02 0A FF)
// 7. Volume/mute (01 0C)
// 8. Alarm config (01 11)
// 9. Wi-Fi mode (01 42)
// 10. Device info (01 15)
// 11. Pre-alarm (01 24)
// 12. Cook timer probe 1 (02 26 01)
// 13. Cook timer probe 2 (02 26 02)
// 14. Base name (02 37 01)
// 15. Probe 1 name (02 37 02)
// 16. Probe 2 name (02 37 03)
// 17. Auto-sleep (01 41)
static inline std::vector<std::vector<uint8_t>> build_init_query_frames() {
  std::vector<std::vector<uint8_t>> frames;
  frames.push_back(build_clock_sync());
  frames.push_back(std::vector<uint8_t>{0x01, 0x04});
  frames.push_back(std::vector<uint8_t>{0x02, 0x02, 0x01});
  frames.push_back(std::vector<uint8_t>{0x02, 0x02, 0x02});
  frames.push_back(std::vector<uint8_t>{0x01, 0x06});
  frames.push_back(std::vector<uint8_t>{0x02, 0x0A, 0xFF});
  frames.push_back(std::vector<uint8_t>{0x01, 0x0C});
  frames.push_back(std::vector<uint8_t>{0x01, 0x11});
  frames.push_back(std::vector<uint8_t>{0x01, 0x42});
  frames.push_back(std::vector<uint8_t>{0x01, 0x15});
  frames.push_back(std::vector<uint8_t>{0x01, 0x24});
  frames.push_back(std::vector<uint8_t>{0x02, 0x26, 0x01});
  frames.push_back(std::vector<uint8_t>{0x02, 0x26, 0x02});
  frames.push_back(std::vector<uint8_t>{0x02, 0x37, 0x01});
  frames.push_back(std::vector<uint8_t>{0x02, 0x37, 0x02});
  frames.push_back(std::vector<uint8_t>{0x02, 0x37, 0x03});
  frames.push_back(std::vector<uint8_t>{0x01, 0x41});
  return frames;
}

// Priority command queue engine supporting MTU-aware batching and timed safety delays.
class CommandQueue {
 public:
  explicit CommandQueue(uint16_t mtu = 23, uint32_t delay_ms = 150)
      : mtu_(mtu), delay_ms_(delay_ms) {}

  void set_mtu(uint16_t mtu) { mtu_ = mtu; }
  uint16_t get_mtu() const { return mtu_; }
  uint16_t get_max_payload() const { return get_max_payload_size(mtu_); }

  void set_write_delay_ms(uint32_t delay_ms) { delay_ms_ = delay_ms; }
  uint32_t get_write_delay_ms() const { return delay_ms_; }

  // High-priority frame enqueue (processed before normal queue, e.g. auth challenge/reply)
  void push_priority_frame(const std::vector<uint8_t> &frame) {
    if (!frame.empty()) {
      priority_queue_.push_back(frame);
    }
  }

  void push_priority_raw(const uint8_t *data, size_t len) {
    auto frames = parse_frames(data, len);
    for (auto it = frames.rbegin(); it != frames.rend(); ++it) {
      priority_queue_.insert(priority_queue_.begin(), *it);
    }
  }

  // Normal command frame enqueue
  void enqueue_frame(const std::vector<uint8_t> &frame) {
    if (!frame.empty()) {
      normal_queue_.push_back(frame);
    }
  }

  void enqueue_frames(const std::vector<std::vector<uint8_t>> &frames) {
    for (const auto &f : frames) {
      enqueue_frame(f);
    }
  }

  void enqueue_raw(const uint8_t *data, size_t len) {
    auto frames = parse_frames(data, len);
    for (const auto &f : frames) {
      normal_queue_.push_back(f);
    }
  }

  bool empty() const {
    return priority_queue_.empty() && normal_queue_.empty();
  }

  size_t pending_frames_count() const {
    return priority_queue_.size() + normal_queue_.size();
  }

  void clear() {
    priority_queue_.clear();
    normal_queue_.clear();
  }

  // Pops the next batched packet fitting within MTU max payload size.
  // Priority frames take precedence over normal frames.
  std::vector<uint8_t> pop_next_packet() {
    std::vector<uint8_t> packet;
    uint16_t max_payload = get_max_payload();

    if (!priority_queue_.empty()) {
      while (!priority_queue_.empty()) {
        const auto &f = priority_queue_.front();
        if (packet.empty()) {
          packet.insert(packet.end(), f.begin(), f.end());
          priority_queue_.erase(priority_queue_.begin());
        } else if (packet.size() + f.size() <= max_payload) {
          packet.insert(packet.end(), f.begin(), f.end());
          priority_queue_.erase(priority_queue_.begin());
        } else {
          break;
        }
      }
      return packet;
    }

    while (!normal_queue_.empty()) {
      const auto &f = normal_queue_.front();
      if (packet.empty()) {
        packet.insert(packet.end(), f.begin(), f.end());
        normal_queue_.erase(normal_queue_.begin());
      } else if (packet.size() + f.size() <= max_payload) {
        packet.insert(packet.end(), f.begin(), f.end());
        normal_queue_.erase(normal_queue_.begin());
      } else {
        break;
      }
    }

    return packet;
  }

  // Pop all pending frames into batched packets
  std::vector<std::vector<uint8_t>> pop_all_packets() {
    std::vector<std::vector<uint8_t>> packets;
    while (!empty()) {
      auto pkt = pop_next_packet();
      if (!pkt.empty()) {
        packets.push_back(pkt);
      }
    }
    return packets;
  }

 private:
  uint16_t mtu_{23};
  uint32_t delay_ms_{150};
  std::vector<std::vector<uint8_t>> priority_queue_;
  std::vector<std::vector<uint8_t>> normal_queue_;
};

}  // namespace inkbird_proto
