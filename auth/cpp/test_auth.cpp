#include "inkbird_auth.h"
#ifdef INKBIRD_AUTH_TEST
#include <cstdio>
#include <cstring>
#include <cassert>

struct V { const char *ch; const char *rsp; };
static const V VEC[] = {
  {"2a19e11e78aa","e2019f5a186a78"},{"5d734b60667d","2100e45a186a9c"},
  {"47377c8de21e","a401135b186aa5"},{"596c67b2e5d3","80003a5b186a8f"},
  {"cb6ec0dcf745","1e02665b186a54"},{"b5af2104872d","41038f5b186a78"},
  {"ffa2421a66a9","2b00a75b186a24"},{"8950e5402fc7","2f02cf5b186a85"},
  {"6ba0ca5c6ee9","2103ec5b186a10"},{"2daa38762211","d201075c186a2b"},
  {"a00e0f1e07ce","92009259186afd"},{"b806c756e057","0e03cd57186aa1"},
  {"4a6db7788717","7201f157186a87"},{"ec7039b602f2","64033158186a4c"},
  {"3e3548d38de7","52015058186ae8"},{"b0b70b26dcec","6d01265d186a2a"},
  {"d228101ad821","aa02325f186aa0"},
};

static std::vector<uint8_t> hx(const char *s){
  std::vector<uint8_t> v;
  for(size_t i=0;s[i]&&s[i+1];i+=2){
    auto f=[](char c){return c<='9'?c-'0':(c|32)-'a'+10;};
    v.push_back((uint8_t)((f(s[i])<<4)|f(s[i+1])));
  }
  return v;
}

static std::vector<uint8_t> inkbird_build_verify(const std::vector<uint8_t> &challenge,
                                          uint32_t epoch_seconds,
                                          uint16_t ms_rem) {
  uint8_t body[7];
  body[0] = (uint8_t)(ms_rem & 0xFF);
  body[1] = (uint8_t)((ms_rem >> 8) & 0xFF);
  body[2] = (uint8_t)(epoch_seconds & 0xFF);
  body[3] = (uint8_t)((epoch_seconds >> 8) & 0xFF);
  body[4] = (uint8_t)((epoch_seconds >> 16) & 0xFF);
  body[5] = (uint8_t)((epoch_seconds >> 24) & 0xFF);

  uint8_t buf8[8];
  for (int i = 0; i < 6; i++) buf8[i] = body[i];
  buf8[6] = inkbird_proto::crc8_dvbs2(body, 6);
  buf8[7] = inkbird_proto::crc8_cdma2000(challenge.data(), challenge.size());
  body[6] = inkbird_proto::crc8_dvbs2(buf8, 8);

  return std::vector<uint8_t>(body, body + 7);
}

static void test_auth_vectors() {
  printf("--- Testing Auth Vectors ---\n");
  int ok = 0, n = sizeof(VEC) / sizeof(VEC[0]);
  for (int k = 0; k < n; k++) {
    auto ch = hx(VEC[k].ch);
    auto rsp = hx(VEC[k].rsp);
    uint32_t epoch = rsp[2] | (rsp[3] << 8) | (rsp[4] << 16) | ((uint32_t)rsp[5] << 24);
    uint16_t rem = (uint16_t)((rsp[1] << 8) | rsp[0]);
    auto out = inkbird_build_verify(ch, epoch, rem);
    bool match = (memcmp(out.data(), rsp.data(), 7) == 0);
    ok += match;
    printf("%s -> got ", VEC[k].rsp);
    for (auto b : out) printf("%02x", b);
    printf("  %s\n", match ? "OK" : "FAIL");
  }
  printf("%d/%d vectors pass\n\n", ok, n);
  assert(ok == n);
}

static void test_mtu_payload_calculation() {
  printf("--- Testing MTU Payload Calculations ---\n");
  assert(inkbird_proto::get_max_payload_size(23) == 20);
  assert(inkbird_proto::get_max_payload_size(20) == 20); // fallback minimum
  assert(inkbird_proto::get_max_payload_size(30) == 27);
  assert(inkbird_proto::get_max_payload_size(247) == 244);
  assert(inkbird_proto::get_max_payload_size(512) == 509);
  printf("MTU payload calculation OK\n\n");
}

static void test_frame_parsing() {
  printf("--- Testing Frame Parsing ---\n");
  // Concatenated block: 01 04 (2 bytes), 02 02 01 (3 bytes), 01 06 (2 bytes)
  std::vector<uint8_t> concat = {0x01, 0x04, 0x02, 0x02, 0x01, 0x01, 0x06};
  auto frames = inkbird_proto::parse_frames(concat);
  assert(frames.size() == 3);
  assert(frames[0] == (std::vector<uint8_t>{0x01, 0x04}));
  assert(frames[1] == (std::vector<uint8_t>{0x02, 0x02, 0x01}));
  assert(frames[2] == (std::vector<uint8_t>{0x01, 0x06}));
  printf("Frame parsing OK\n\n");
}

static void test_init_query_frames() {
  printf("--- Testing Initial Configuration Query Frames ---\n");
  auto init_frames = inkbird_proto::build_init_query_frames();
  printf("Total initial query frames: %zu\n", init_frames.size());
  assert(init_frames.size() == 17);

  // Check clock sync frame (Type 0x19, length header 0x07)
  assert(init_frames[0].size() == 8);
  assert(init_frames[0][0] == 0x07);
  assert(init_frames[0][1] == 0x19);

  // Check all query settings use state report types (even/designated report types)
  assert(init_frames[1] == (std::vector<uint8_t>{0x01, 0x04})); // unit
  assert(init_frames[2] == (std::vector<uint8_t>{0x02, 0x02, 0x01})); // target P1
  assert(init_frames[3] == (std::vector<uint8_t>{0x02, 0x02, 0x02})); // target P2
  assert(init_frames[4] == (std::vector<uint8_t>{0x01, 0x06})); // brightness
  assert(init_frames[5] == (std::vector<uint8_t>{0x02, 0x0A, 0xFF})); // calibration
  assert(init_frames[6] == (std::vector<uint8_t>{0x01, 0x0C})); // volume
  assert(init_frames[7] == (std::vector<uint8_t>{0x01, 0x11})); // alarm
  assert(init_frames[8] == (std::vector<uint8_t>{0x01, 0x42})); // wifi
  assert(init_frames[9] == (std::vector<uint8_t>{0x01, 0x15})); // device info
  assert(init_frames[10] == (std::vector<uint8_t>{0x01, 0x24})); // pre-alarm
  assert(init_frames[11] == (std::vector<uint8_t>{0x02, 0x26, 0x01})); // timer P1
  assert(init_frames[12] == (std::vector<uint8_t>{0x02, 0x26, 0x02})); // timer P2
  assert(init_frames[13] == (std::vector<uint8_t>{0x02, 0x37, 0x01})); // base name
  assert(init_frames[14] == (std::vector<uint8_t>{0x02, 0x37, 0x02})); // P1 name
  assert(init_frames[15] == (std::vector<uint8_t>{0x02, 0x37, 0x03})); // P2 name
  assert(init_frames[16] == (std::vector<uint8_t>{0x01, 0x41})); // auto-sleep

  printf("All 17 initial configuration query frames validated OK\n\n");
}

static void test_mtu_batching_and_queue() {
  printf("--- Testing Dynamic MTU Batching & CommandQueue ---\n");

  // Test 1: Batching all 17 init query frames at MTU=23 (max payload = 20)
  auto init_frames = inkbird_proto::build_init_query_frames();
  auto packets_23 = inkbird_proto::batch_frames(init_frames, 23);

  printf("MTU=23 (max payload=20): %zu frames batched into %zu packets\n",
         init_frames.size(), packets_23.size());

  for (size_t i = 0; i < packets_23.size(); i++) {
    printf("  Packet %zu size: %zu bytes <= 20 bytes\n", i + 1, packets_23[i].size());
    assert(packets_23[i].size() <= 20);
  }

  // Verify total payload size before and after batching matches
  size_t total_init_bytes = 0;
  for (const auto &f : init_frames) total_init_bytes += f.size();
  size_t total_packet_bytes = 0;
  for (const auto &p : packets_23) total_packet_bytes += p.size();
  assert(total_init_bytes == total_packet_bytes);
  printf("Total frames size = %zu bytes, Total batched packets size = %zu bytes (zero byte loss!)\n",
         total_init_bytes, total_packet_bytes);

  // Test 2: MTU=247 (max payload = 244)
  auto packets_247 = inkbird_proto::batch_frames(init_frames, 247);
  assert(packets_247.size() == 1);
  assert(packets_247[0].size() == total_init_bytes);
  printf("MTU=247: All %zu frames batched into single %zu-byte packet\n",
         init_frames.size(), packets_247[0].size());

  // Test 3: CommandQueue with Priority Auth Frame
  inkbird_proto::CommandQueue q(23, 150);
  assert(q.get_write_delay_ms() == 150);

  // Enqueue 17 configuration queries
  q.enqueue_frames(init_frames);
  assert(q.pending_frames_count() == 17);

  // Push high-priority Auth response frame (08 FC <7 bytes>)
  std::vector<uint8_t> auth_frame = {0x08, 0xFC, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
  q.push_priority_frame(auth_frame);
  assert(q.pending_frames_count() == 18);

  // First packet popped MUST be the priority auth frame!
  auto pkt1 = q.pop_next_packet();
  assert(pkt1 == auth_frame);
  printf("Priority auth response popped FIRST before configuration query frames OK\n");

  // Subsequent packets pop the configuration queries batched <= 20 bytes
  auto remaining_packets = q.pop_all_packets();
  for (const auto &pkt : remaining_packets) {
    assert(pkt.size() <= 20);
  }
  assert(q.empty());
  printf("Command queue drained and verified OK\n\n");
}

int main() {
  test_auth_vectors();
  test_mtu_payload_calculation();
  test_frame_parsing();
  test_init_query_frames();
  test_mtu_batching_and_queue();
  printf("ALL C++ TESTS PASSED SUCCESSFULLY!\n");
  return 0;
}
#endif
