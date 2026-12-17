// SPDX-License-Identifier: GPL-3.0-or-later

#include "fairplay.h"

#include <atomic>
#include <cstring>
#include <mutex>

#include "identity.h"
#include "log.h"
#include "path.h"

namespace idroid::fairplay {
namespace {

constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xe00002c2);
constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xe00002c7);
constexpr int32_t kIOReturnNoSpace = static_cast<int32_t>(0xe00002db);

// 'OFP1' | version | device id | public half | signature. Self-signed by the identity below: the
// signature is an HMAC over every field before it, so a blob another boot made does not verify.
constexpr uint32_t fourcc(char a, char b, char c, char d) {
  return static_cast<uint32_t>(static_cast<uint8_t>(a)) |
         (static_cast<uint32_t>(static_cast<uint8_t>(b)) << 8) |
         (static_cast<uint32_t>(static_cast<uint8_t>(c)) << 16) |
         (static_cast<uint32_t>(static_cast<uint8_t>(d)) << 24);
}
constexpr uint32_t kIdentityMagic = fourcc('O', 'F', 'P', '1');
constexpr uint32_t kScopedMagic = fourcc('O', 'F', 'S', '1');
constexpr uint32_t kHwInfoMagic = fourcc('O', 'H', 'W', '1');
constexpr uint32_t kVersion = 1;
constexpr uint32_t kIdentitySize = 4 + 4 + 32 + 32 + 32;  // 104
constexpr uint32_t kScopedSize = 4 + 4 + 4 + 32 + 32 + 32 + 32;  // 140
constexpr uint32_t kHwInfoSize = 24;                     // 16-byte head + 8-byte tail
constexpr uint32_t kStatusWordSize = 4;

// `adid`'s provisioning frame: the 552-byte FairPlay kernel RPC frame `fairplayd` stages, at the
// size `adid` stages it — three leading words, the 20-byte header, the payload, then the payload's
// length and a status. 12 + 20 + 104 + 4 + 4 = 144.
constexpr uint32_t kProvisioningFrame = 144;
constexpr uint32_t kProvisioningHead = 12 + 20;  // 32: the caller's own bytes, left alone
constexpr uint32_t kProvisioningTail = 8;        // payload length and status
constexpr uint32_t kProvisioningPayload = kProvisioningFrame - kProvisioningHead - kProvisioningTail;
static_assert(kProvisioningPayload == kIdentitySize, "the provisioning payload holds the identity certificate");

constexpr uint32_t kScopedMaxMode = 1;     // 0 basic, 1 full
constexpr uint32_t kScopedMaxScope = 64;   // the longest scope label
constexpr uint32_t kMaxLabel = 64;         // the longest keyseed label
constexpr uint32_t kDeviceType = 1;        // this service's own code, never an Apple type
constexpr uint32_t kDeviceTypeCodeSize = 4;
constexpr uint32_t kDeviceTypeWire = 16;   // the recovered selector-26 frame
constexpr uint32_t kKindMin = 1;
constexpr uint32_t kKindMax = 20;          // the band AMS's own check accepts

// ---- SHA-256 and HMAC-SHA-256 ----------------------------------------------------------------
// Small enough to live here rather than be shared with kernel/codesign.cpp, which keeps its own
// inside its namespace: this file must link into the host test on its own.

// SHA-256 (FIPS 180-4), as a context so that an HMAC's inner hash can take the padded key and the
// payload one after the other instead of into one buffer.
struct Sha {
  uint32_t h[8];
  uint8_t buf[64];
  uint64_t bits = 0;
  size_t used = 0;

  Sha()
      : h{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
          0x5be0cd19} {}

  void block(const uint8_t* blk);
  void update(const uint8_t* data, size_t len);
  void final(uint8_t out[32]);
};

void Sha::block(const uint8_t* blk) {
  static constexpr uint32_t kK[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  };
  auto rotr = [](uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); };
  auto be32 = [](const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
  };
  auto compress = [&](const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) w[i] = be32(blk + i * 4);
    for (int i = 16; i < 64; ++i) {
      const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ (~e & g);
      const uint32_t t1 = hh + s1 + ch + kK[i] + w[i];
      const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t t2 = s0 + maj;
      hh = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  };
  compress(blk);
}

void Sha::update(const uint8_t* data, size_t len) {
  bits += static_cast<uint64_t>(len) * 8;
  while (len) {
    const size_t take = len < sizeof buf - used ? len : sizeof buf - used;
    memcpy(buf + used, data, take);
    used += take;
    data += take;
    len -= take;
    if (used == sizeof buf) {
      block(buf);
      used = 0;
    }
  }
}

void Sha::final(uint8_t out[32]) {
  const uint64_t total = bits;
  const uint8_t pad = 0x80;
  update(&pad, 1);
  const uint8_t zero = 0;
  while (used != 56) update(&zero, 1);
  uint8_t length[8];
  for (int k = 0; k < 8; ++k) length[k] = static_cast<uint8_t>(total >> (56 - 8 * k));
  update(length, sizeof length);  // the tail block goes out with `used` back at 0
  for (int i = 0; i < 8; ++i) {
    out[4 * i] = static_cast<uint8_t>(h[i] >> 24);
    out[4 * i + 1] = static_cast<uint8_t>(h[i] >> 16);
    out[4 * i + 2] = static_cast<uint8_t>(h[i] >> 8);
    out[4 * i + 3] = static_cast<uint8_t>(h[i]);
  }
}

void sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  Sha s;
  s.update(data, len);
  s.final(out);
}

// RFC 2104 over SHA-256.
void hmac(const uint8_t* key, size_t key_len, const uint8_t* data, size_t len, uint8_t out[32]) {
  uint8_t block[64] = {};
  if (key_len > sizeof block) {
    sha256(key, key_len, block);
  } else {
    memcpy(block, key, key_len);
  }
  uint8_t pad[64], digest[32];
  for (size_t i = 0; i < 64; ++i) pad[i] = block[i] ^ 0x36;
  Sha inner;
  inner.update(pad, sizeof pad);
  inner.update(data, len);
  inner.final(digest);
  for (size_t i = 0; i < 64; ++i) pad[i] = block[i] ^ 0x5c;
  Sha outer;
  outer.update(pad, sizeof pad);
  outer.update(digest, sizeof digest);
  outer.final(out);
}

// ---- the device identity ---------------------------------------------------------------------
// Made once per process from this boot's root and the model, so that every process of one
// installation derives the same identity and another installation's root, or another model,
// derives another — a device restore on a real phone changes its identity the same way. The root
// is the secret: nothing else leaves this file, and only the public half is ever returned.

struct Identity {
  uint8_t root[32];
  uint8_t key[32];     // HMAC key of every signature this service makes
  uint8_t device[32];  // the public device id, what a blob names
};

const Identity& identity_of() {
  static Identity id;
  static std::mutex lock;
  static bool made;
  std::lock_guard<std::mutex> hold(lock);
  if (made) return id;
  // A label, then what tells one installation from another: the root directory the guest runs
  // in, the model, and the board. A root given as nothing (a boot without one) falls back to the
  // model alone, which is the same identity on every installation of that model.
  std::string seed = "idroid FairPlayIOKit device root:";
  seed += path::root();
  seed += ':';
  seed += identity::get().machine;
  seed += ':';
  seed += identity::get().board;
  sha256(reinterpret_cast<const uint8_t*>(seed.data()), seed.size(), id.root);
  const char* key_label = "identity key";
  hmac(id.root, sizeof id.root, reinterpret_cast<const uint8_t*>(key_label), strlen(key_label), id.key);
  const char* id_label = "device id";
  hmac(id.root, sizeof id.root, reinterpret_cast<const uint8_t*>(id_label), strlen(id_label), id.device);
  made = true;
  return id;
}

// The identity certificate: every field signed with the identity's key, so that a blob is this
// service's and this boot's (selector 8 says so again before a client trusts one).
void sign_identity(uint8_t out[kIdentitySize]) {
  const Identity& id = identity_of();
  memcpy(out, &kIdentityMagic, 4);
  memcpy(out + 4, &kVersion, 4);
  memcpy(out + 8, id.device, 32);
  const char* pub_label = "public half";
  hmac(id.key, sizeof id.key, reinterpret_cast<const uint8_t*>(pub_label), strlen(pub_label), out + 40);
  hmac(id.key, sizeof id.key, out, 72, out + 72);
}

bool verify_identity(const uint8_t* blob) {
  const Identity& id = identity_of();
  uint32_t magic = 0;
  memcpy(&magic, blob, 4);
  if (magic != kIdentityMagic) return false;
  uint8_t sig[32];
  hmac(id.key, sizeof id.key, blob, 72, sig);
  return memcmp(sig, blob + 72, 32) == 0;
}

// The scoped blob (selector 21): the device id signed together with the caller's scope label and
// request, and its mode byte, so the signature covers what the caller asked for.
void sign_scoped(uint32_t mode, const uint8_t* label, size_t label_len, const uint8_t* request,
                 size_t request_len, uint8_t out[kScopedSize]) {
  const Identity& id = identity_of();
  memcpy(out, &kScopedMagic, 4);
  memcpy(out + 4, &kVersion, 4);
  memcpy(out + 8, &mode, 4);
  memcpy(out + 12, id.device, 32);
  {
    std::string scope = "scope";
    scope.append(reinterpret_cast<const char*>(label), label_len);
    hmac(id.root, sizeof id.root, reinterpret_cast<const uint8_t*>(scope.data()), scope.size(), out + 44);
  }
  if (request_len)
    hmac(id.root, sizeof id.root, request, request_len, out + 76);
  else
    memset(out + 76, 0, 32);
  hmac(id.key, sizeof id.key, out, 108, out + 108);
}

bool verify_scoped(const uint8_t* blob) {
  const Identity& id = identity_of();
  uint32_t magic = 0;
  memcpy(&magic, blob, 4);
  if (magic != kScopedMagic) return false;
  uint8_t sig[32];
  hmac(id.key, sizeof id.key, blob, 108, sig);
  return memcmp(sig, blob + 108, 32) == 0;
}

// The 4-byte answer to a caller that offers only four bytes (the live `fairplayd.H2` queries ask
// for that): this service's own version and whether the identity came from the root.
uint32_t status_word() { return (kVersion << 24) | 1u; }

// Which fact a hardware-info kind reports. Our own allocation (no Apple kind number is evidenced
// anywhere); the shape of the record is the one AMS's consumer validates, the numbers in it are not.
uint64_t hw_value(uint32_t kind, uint32_t* flags) {
  switch (kind) {
    case 1: *flags = 0x3; return kDeviceType;  // root record: the type, root keyed, self-tested
    case 2: return kDeviceType;
    case 3: return 0x3;  // scoped-sign modes: basic and full
    case 4: return kMaxLabel;
    case 5: return kIdentitySize;
    case 6: return kScopedSize;
    case 7: return 0x3;  // what selector 8 verifies: identity and scoped blobs
    case 8: return 3;    // started and self-tested
    case 18: return identity::get().machine[0] ? 1 : 0;
    case 19: return 1;   // the root came from this installation
    default: return 0;   // counters this service does not keep, and the spare
  }
}

// One line a selector, per process, so a boot's log names what was answered and how.
bool said(uint32_t selector) {
  static std::atomic<uint32_t> seen[4];
  if (selector >= 128) return false;
  const uint32_t bit = 1u << (selector & 31);
  std::atomic<uint32_t>& word = seen[selector >> 5];
  const uint32_t before = word.fetch_or(bit, std::memory_order_relaxed);
  return (before & bit) == 0;
}

const char* name_of(uint32_t selector) {
  switch (selector) {
    case 0: case 1: case 2: case 3: case 4: case 5: return "open/init handshake";
    case 7: return "keyseed";
    case 8: return "verify identity";
    case 21: return "scoped identity sign";
    case 22: return "device identity";
    case 23: return "hardware info";
    case 26: return "device type";
    case 100: return "provisioning";
    default: return nullptr;
  }
}

int32_t done(uint32_t selector, size_t in_len, size_t out_len, int32_t rc) {
  if (said(selector)) {
    const char* name = name_of(selector);
    logf("FairPlay selector %u (%s) in=%zu out=%zu -> %#x%s", selector, name ? name : "not answered",
         in_len, out_len, static_cast<uint32_t>(rc), rc ? "" : " (answered)");
  }
  return rc;
}

// Selector 100: the certificate takes the payload's place inside the caller's own frame and the
// two tail words say how much was written and that it went well. The caller's 32 header bytes are
// its own and are left exactly as it staged them.
int32_t provisioning(const std::string& in, uint32_t out_cap, std::vector<uint8_t>& out) {
  if (out_cap < kStatusWordSize) return kIOReturnNoSpace;
  if (in.size() < kProvisioningHead + kProvisioningTail) {
    // Nothing to put a payload in: the same version/status word the other queries answer.
    const uint32_t word = status_word();
    out.assign(reinterpret_cast<const uint8_t*>(&word), reinterpret_cast<const uint8_t*>(&word) + 4);
    return 0;
  }
  if (in.size() > out_cap) return kIOReturnNoSpace;  // the reply is the caller's frame, in place
  std::vector<uint8_t> frame(in.begin(), in.end());
  uint8_t cert[kIdentitySize];
  sign_identity(cert);
  const size_t room = frame.size() - kProvisioningHead - kProvisioningTail;
  const uint32_t wrote = static_cast<uint32_t>(room < kIdentitySize ? room : kIdentitySize);
  memcpy(frame.data() + kProvisioningHead, cert, wrote);
  const int32_t status = 0;
  memcpy(frame.data() + frame.size() - 8, &wrote, 4);
  memcpy(frame.data() + frame.size() - 4, &status, 4);
  out = std::move(frame);
  return 0;
}

int32_t device_identity(uint32_t out_cap, std::vector<uint8_t>& out) {
  if (out_cap < kStatusWordSize) return kIOReturnNoSpace;
  if (out_cap >= kIdentitySize) {
    out.resize(kIdentitySize);
    sign_identity(out.data());
    return 0;
  }
  const uint32_t word = status_word();
  out.assign(reinterpret_cast<const uint8_t*>(&word), reinterpret_cast<const uint8_t*>(&word) + 4);
  return 0;
}

int32_t hardware_info(const std::string& in, uint32_t out_cap, std::vector<uint8_t>& out) {
  uint32_t kind = kKindMin;
  if (!in.empty()) {
    if (in.size() != 4) return kIOReturnBadArgument;
    memcpy(&kind, in.data(), 4);
  }
  if (kind < kKindMin || kind > kKindMax) return kIOReturnBadArgument;
  if (out_cap < kStatusWordSize) return kIOReturnNoSpace;
  uint32_t flags = 0;
  const uint64_t value = hw_value(kind, &flags);
  if (out_cap >= kHwInfoSize) {
    out.assign(kHwInfoSize, 0);
    memcpy(out.data(), &kHwInfoMagic, 4);
    memcpy(out.data() + 4, &kind, 4);
    memcpy(out.data() + 8, &value, 8);
    memcpy(out.data() + 16, &flags, 4);
  } else {
    const uint32_t word = static_cast<uint32_t>(value);
    out.assign(reinterpret_cast<const uint8_t*>(&word), reinterpret_cast<const uint8_t*>(&word) + 4);
  }
  return 0;
}

int32_t device_type(uint32_t out_cap, std::vector<uint8_t>& out) {
  if (out_cap < kDeviceTypeCodeSize) return kIOReturnNoSpace;
  const size_t len = out_cap >= kDeviceTypeWire ? kDeviceTypeWire : kDeviceTypeCodeSize;
  out.assign(len, 0);
  memcpy(out.data(), &kDeviceType, 4);
  const char* model = identity::get().machine;
  const size_t model_len = strlen(model) < kDeviceTypeWire - kDeviceTypeCodeSize
                               ? strlen(model)
                               : kDeviceTypeWire - kDeviceTypeCodeSize;
  memcpy(out.data() + kDeviceTypeCodeSize, model, model_len);
  return 0;
}

int32_t scoped_sign(const std::string& in, uint32_t out_cap, std::vector<uint8_t>& out) {
  if (out_cap < kScopedSize) return kIOReturnNoSpace;
  // [mode][scope length][scope][request]: anything else is a real Apple frame, whose crypto this
  // service does not have and will not fake.
  if (in.size() < 2 || static_cast<uint8_t>(in[0]) > kScopedMaxMode) return kIOReturnUnsupported;
  const size_t scope_len = static_cast<uint8_t>(in[1]);
  if (scope_len > kScopedMaxScope || scope_len > in.size() - 2) return kIOReturnUnsupported;
  const uint32_t mode = static_cast<uint8_t>(in[0]);
  const uint8_t* label = reinterpret_cast<const uint8_t*>(in.data()) + 2;
  const uint8_t* request = label + scope_len;
  const size_t request_len = in.size() - 2 - scope_len;
  out.resize(kScopedSize);
  sign_scoped(mode, label, scope_len, request, request_len, out.data());
  return 0;
}

int32_t keyseed(const std::string& in, uint32_t out_cap, std::vector<uint8_t>& out) {
  if (out_cap < 32) return kIOReturnNoSpace;
  const std::string label = in.empty() ? std::string("keyseed") : in.substr(0, kMaxLabel);
  const Identity& id = identity_of();
  out.resize(32);
  hmac(id.root, sizeof id.root, reinterpret_cast<const uint8_t*>(label.data()), label.size(), out.data());
  return 0;
}

}  // namespace

const Service* services(size_t* count) {
  // The base class both entries carry is `FairPlayIOKit`, so one match on either spelling (and on
  // the base name) finds the entry it names, as XNU's class hierarchy would.
  static const Service kServices[] = {
      {"com_apple_driver_FairPlayIOKit", "com_apple_driver_FairPlayIOKit",
       "com_apple_driver_FairPlayIOKitUserClient", "FairPlayIOKit"},
      {"AvpFairPlayDriver", "AvpFairPlayDriver", "AvpFairPlayUserClient", "AvpFairPlayDriver"},
  };
  if (count) *count = sizeof kServices / sizeof kServices[0];
  return kServices;
}

int32_t method(uint32_t selector, const std::string& in, uint32_t out_cap, std::vector<uint8_t>& out) {
  out.clear();
  int32_t rc;
  switch (selector) {
    case 0: case 1: case 2: case 3: case 4: case 5:
      // The open/init handshake: success with no outputs, so a client that initialises the
      // channel keeps it. A refusal here is what makes a client reopen forever.
      rc = 0;
      break;
    case 7: rc = keyseed(in, out_cap, out); break;
    case 8: {
      if (in.size() == kIdentitySize) {
        rc = verify_identity(reinterpret_cast<const uint8_t*>(in.data())) ? 0 : kIOReturnUnsupported;
      } else if (in.size() == kScopedSize) {
        rc = verify_scoped(reinterpret_cast<const uint8_t*>(in.data())) ? 0 : kIOReturnUnsupported;
      } else {
        rc = kIOReturnBadArgument;
      }
      break;
    }
    case 21: rc = scoped_sign(in, out_cap, out); break;
    case 22: rc = device_identity(out_cap, out); break;
    case 23: rc = hardware_info(in, out_cap, out); break;
    case 26: rc = device_type(out_cap, out); break;
    case 100: rc = provisioning(in, out_cap, out); break;
    default:
      // A selector this service does not answer, named once per process so the boot says what a
      // client wanted. 0xe00002c7 is what iokit.cpp answers an unimplemented user client with.
      rc = kIOReturnUnsupported;
      break;
  }
  if (rc) out.clear();
  return done(selector, in.size(), out.size(), rc);
}

}  // namespace idroid::fairplay
