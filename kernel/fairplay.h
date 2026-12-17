// SPDX-License-Identifier: GPL-3.0-or-later

// FairPlayIOKit, as its user client sees it: the service `adid` asks for while it provisions
// Anisette data, and the software device identity it is answered with.
//
// A live boot of 2026-12-16 (nidroid-adi-poc/probe-logs/probe8-adid-live-2026-12-16.log) ran
// ADI provisioning to the fifth of its six steps — `ADIProvisioningStart succeeded!` after
// Apple's MidService answered 200 — and then stopped at the last one:
//
//   IOKit match <dict><key>IOProviderClass</key><string>com_apple_driver_FairPlayIOKit</string></dict> -> 0
//   ADIProvisioningEnd failed. Error: -43004
//
// `adid` holds `com.apple.private.FairPlayIOKitUserClient.access` and the two user-client class
// names in `com.apple.security.iokit-user-client-class`, imports only `IOServiceMatching`,
// `IOServiceOpen` and `IOConnectCallStructMethod`, and had no service to open: nothing in the
// registry answers to that name. This is that service, in software, the way the firmware's own
// kexts are stood in for elsewhere in kernel/: the registry entry, its two class spellings, and
// the user-client methods the callers are known to send.
//
// What it can and cannot be: there is no Secure Enclave here, so the identity is made from this
// boot's root rather than from a chip, and the certificate is self-signed by it. Nothing Apple
// could check a signature against is invented — that is what makes the identity useful to a
// provisioning step that only needs a device-bound blob, and useless as proof of Apple hardware.
// What needs Apple's per-device keys (content keys, app decryption) stays unanswered, as it must.
//
// The methods, and where each one's number and shape come from:
//   0-5    the open/init handshake, answered with success and no outputs, so a client that
//          initialises the channel keeps it instead of reopening on every call;
//   100    `adid`'s provisioning call (in=144 out=144), the one the live boot needed. The frame
//          is the 552-byte FairPlay kernel RPC frame that `fairplayd` stages, at the size `adid`
//          stages it: three leading words, 20 header bytes, the payload, then the payload's
//          length and a status (12 + 20 + 104 + 4 + 4 = 144). The payload takes the 104-byte
//          self-signed identity certificate, in place, and the caller's own 32 header bytes are
//          left as it staged them;
//   22     device identity (the recovered NULL-input, out-by-reference query): the same 104-byte
//          certificate, or a 4-byte version/status word where a caller offers only 4;
//   23     hardware info (the same query shape): a 24-byte kind-tagged record, kinds 1..20;
//   26     device type (the recovered 16-byte in-place control op): word 0 the code, then the
//          first 12 bytes of the model;
//   21     scoped identity sign (the recovered 552-byte in-place workhorse, in the shape this
//          service's callers send it): a 140-byte scoped blob self-signed with the identity;
//   7, 8   keyseed for a caller's label, and verify a blob this service signed;
//   other  answered `kIOReturnUnsupported` (0xe00002c7) and logged once, so a boot names what
//          else a caller asked for. Never a fabricated Apple answer.
//
// Reference: OneiOS's `OneiOSFairPlay.cpp` and its recovered-ABI notes (that file's own header:
// BSD-2-Clause-Patent) describe the same selector surface and the same 144-byte provisioning frame,
// and its notes are where the numbers 22, 23 and 26 and that frame's shape were recovered from
// `fairplayd.H2`; 100 was seen in a live boot. No code is taken from it: what is shared here is the
// wire numbers and layouts it documented, which CONTRIBUTING.md allows when the origin is named.
#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace idroid::fairplay {

// A registry entry a client matches, and the user-client class it expects to open. A phone whose
// `kern.hv_vmm_present` is 0 (this guest) matches the first; one that reports it matches the Avp
// spelling. Both are published so either path finds a service.
struct Service {
  const char* name;
  const char* cls;
  const char* user_client;
  const char* match_category;
};
const Service* services(size_t* count);

// Answers one `io_connect_method` of a FairPlay user client. `in` is the caller's structure
// input (in-band, or already copied out of its memory descriptor), `out_cap` the room its
// structure output has; the reply goes to `out`. Returns a kIOReturn.
int32_t method(uint32_t selector, const std::string& in, uint32_t out_cap, std::vector<uint8_t>& out);

}  // namespace idroid::fairplay
