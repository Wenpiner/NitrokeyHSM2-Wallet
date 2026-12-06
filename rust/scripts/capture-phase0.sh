#!/usr/bin/env bash
# Strictly read-only Phase 0 hardware capture script for Nitrokey HSM 2 (macOS).
#
# Security guarantees:
# - NEVER prompts for, accepts, guesses, or transmits a PIN.
# - NEVER sends INS_VERIFY (00 20 00 81 with PIN bytes) to the HSM.
# - Only reads USB descriptors, power-on ATR, read-only public PKCS#15 EFs
#   (EF.2F02, EF.C4xx, EF.CExx), and optionally tests 64-byte-multiple bulk-IN ZLP.
#
# Output directory:
#   rust/crates/wallet-core/tests/fixtures/opensc/
set -euo pipefail

VID_HEX="0x20a0"
PID_HEX="0x4230"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$REPO_ROOT/rust/crates/wallet-core/tests/fixtures/opensc"
mkdir -p "$OUT_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

for cmd in clang pkg-config python3 opensc-tool pkcs11-tool sc-hsm-tool; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: required command '$cmd' not found in PATH." >&2
        exit 1
    fi
done

if ! pkg-config --exists libusb-1.0; then
    echo "ERROR: libusb-1.0 not found via pkg-config (install with: brew install libusb)." >&2
    exit 1
fi

PKCS11_MODULE="${OPENSC_PKCS11_MODULE:-}"
if [[ -z "$PKCS11_MODULE" ]]; then
    for candidate in \
        "/usr/local/lib/opensc-pkcs11.so" \
        "/Library/OpenSC/lib/opensc-pkcs11.so" \
        "/opt/homebrew/lib/opensc-pkcs11.so" \
        "/usr/local/lib/pkcs11/opensc-pkcs11.so"; do
        if [[ -f "$candidate" ]]; then
            PKCS11_MODULE="$candidate"
            break
        fi
    done
fi
if [[ -z "$PKCS11_MODULE" || ! -f "$PKCS11_MODULE" ]]; then
    echo "ERROR: opensc-pkcs11.so not found. Set OPENSC_PKCS11_MODULE=/path/to/opensc-pkcs11.so." >&2
    exit 1
fi

echo "==> Step 1: Compile read-only libusb CCID descriptor & ZLP probe"
cat > "$TMP_DIR/ccid_probe.c" <<'EOF'
#include <libusb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TARGET_VID 0x20A0
#define TARGET_PID 0x4230
#define CCID_CLASS 0x0B
#define CCID_DESC_TYPE 0x21

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void print_hex(const uint8_t *buf, int len) {
    for (int i = 0; i < len; i++) {
        printf("%02x", buf[i]);
        if (i + 1 < len) printf(" ");
    }
}

static const char *exchange_mode_name(uint32_t features) {
    switch (features & 0x00070000U) {
        case 0x00000000U: return "Character (0x00000000)";
        case 0x00010000U: return "TPDU (0x00010000)";
        case 0x00020000U: return "Short APDU (0x00020000)";
        case 0x00040000U: return "Extended APDU (0x00040000)";
        default: return "Unknown/Combined";
    }
}

static int ccid_xfr_read(libusb_device_handle *h, uint8_t ep_in, uint8_t *buf,
                         int cap, int *out_total, int *out_packets,
                         int *packet_lens, int max_packets) {
    int total = 0;
    int pkts = 0;
    int expected_total = -1;

    while (1) {
        int chunk = 0;
        int rc = libusb_bulk_transfer(h, ep_in, buf + total, cap - total, &chunk, 1500);
        if (rc != 0) {
            return rc;
        }
        if (pkts < max_packets) {
            packet_lens[pkts] = chunk;
        }
        pkts++;
        if (total == 0 && chunk == 0) {
            /* Leading ZLP if ever observed */
            continue;
        }
        total += chunk;
        if (total >= 10 && expected_total < 0) {
            uint32_t dw_len = rd_le32(buf + 1);
            expected_total = 10 + (int)dw_len;
            if (expected_total > cap) {
                return LIBUSB_ERROR_OVERFLOW;
            }
        }
        if (expected_total >= 0 && total >= expected_total) {
            break;
        }
    }
    *out_total = total;
    *out_packets = pkts;
    return 0;
}

static int ccid_exchange_block(libusb_device_handle *h, uint8_t ep_out,
                               uint8_t ep_in, uint8_t msg_type,
                               const uint8_t *payload, uint32_t payload_len,
                               uint8_t b_param0, uint8_t *seq, uint8_t *resp,
                               int resp_cap, int *resp_len, int *out_pkts,
                               int *pkt_lens, int max_pkts) {
    uint8_t cmd[1024];
    if (10 + payload_len > sizeof(cmd)) {
        return LIBUSB_ERROR_INVALID_PARAM;
    }
    memset(cmd, 0, 10);
    cmd[0] = msg_type;
    wr_le32(cmd + 1, payload_len);
    cmd[5] = 0; /* bSlot */
    cmd[6] = (*seq)++;
    cmd[7] = b_param0;
    if (payload_len > 0) {
        memcpy(cmd + 10, payload, payload_len);
    }

    int sent = 0;
    int rc = libusb_bulk_transfer(h, ep_out, cmd, (int)(10 + payload_len), &sent, 1500);
    if (rc != 0) {
        return rc;
    }

    for (int wtx = 0; wtx < 20; wtx++) {
        rc = ccid_xfr_read(h, ep_in, resp, resp_cap, resp_len, out_pkts, pkt_lens, max_pkts);
        if (rc != 0) {
            return rc;
        }
        uint8_t cmd_status = resp[7] & 0xC0;
        if (cmd_status == 0x80) {
            /* Time extension requested; continue reading */
            continue;
        }
        if (cmd_status != 0x00) {
            return LIBUSB_ERROR_IO;
        }
        return 0;
    }
    return LIBUSB_ERROR_TIMEOUT;
}

int main(void) {
    libusb_context *ctx = NULL;
    if (libusb_init(&ctx) != 0) {
        fprintf(stderr, "ERROR: libusb_init failed\n");
        return 1;
    }

    libusb_device **devs = NULL;
    ssize_t cnt = libusb_get_device_list(ctx, &devs);
    if (cnt < 0) {
        fprintf(stderr, "ERROR: libusb_get_device_list failed\n");
        libusb_exit(ctx);
        return 1;
    }

    libusb_device *target = NULL;
    int matches = 0;
    struct libusb_device_descriptor matched_desc;

    for (ssize_t i = 0; i < cnt; i++) {
        struct libusb_device_descriptor desc;
        if (libusb_get_device_descriptor(devs[i], &desc) == 0) {
            if (desc.idVendor == TARGET_VID && desc.idProduct == TARGET_PID) {
                target = devs[i];
                matched_desc = desc;
                matches++;
            }
        }
    }

    if (matches == 0) {
        fprintf(stderr, "NO_DEVICE: Nitrokey HSM 2 (VID 0x20A0, PID 0x4230) is not attached.\n");
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx);
        return 2;
    }
    if (matches > 1) {
        fprintf(stderr, "ERROR: %d Nitrokey HSM 2 devices attached; attach only one.\n", matches);
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx);
        return 3;
    }

    printf("usb_vid=0x%04x\n", matched_desc.idVendor);
    printf("usb_pid=0x%04x\n", matched_desc.idProduct);
    printf("bcd_device=0x%04x\n", matched_desc.bcdDevice);

    struct libusb_config_descriptor *cfg = NULL;
    int rc = libusb_get_active_config_descriptor(target, &cfg);
    if (rc != 0 || !cfg) {
        fprintf(stderr, "ERROR: libusb_get_active_config_descriptor failed: %s\n", libusb_strerror(rc));
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx);
        return 1;
    }

    int ccid_iface = -1;
    uint8_t ep_out = 0, ep_in = 0, ep_int = 0;
    uint16_t max_pkt_out = 0, max_pkt_in = 0, max_pkt_int = 0;
    const uint8_t *ccid_desc = NULL;
    int ccid_desc_len = 0;

    for (int i = 0; i < cfg->bNumInterfaces; i++) {
        const struct libusb_interface *iface = &cfg->interface[i];
        for (int a = 0; a < iface->num_altsetting; a++) {
            const struct libusb_interface_descriptor *alt = &iface->altsetting[a];
            if (alt->bInterfaceClass != CCID_CLASS) continue;

            ccid_iface = alt->bInterfaceNumber;
            printf("ccid_interface=%d\n", alt->bInterfaceNumber);
            printf("ccid_altsetting=%d\n", alt->bAlternateSetting);
            printf("ccid_subclass=0x%02x\n", alt->bInterfaceSubClass);
            printf("ccid_protocol=0x%02x\n", alt->bInterfaceProtocol);

            for (int e = 0; e < alt->bNumEndpoints; e++) {
                const struct libusb_endpoint_descriptor *ep = &alt->endpoint[e];
                uint8_t xfer_type = ep->bmAttributes & LIBUSB_TRANSFER_TYPE_MASK;
                uint8_t dir_in = ep->bEndpointAddress & LIBUSB_ENDPOINT_DIR_MASK;
                if (xfer_type == LIBUSB_TRANSFER_TYPE_BULK && !dir_in) {
                    ep_out = ep->bEndpointAddress;
                    max_pkt_out = ep->wMaxPacketSize;
                } else if (xfer_type == LIBUSB_TRANSFER_TYPE_BULK && dir_in) {
                    ep_in = ep->bEndpointAddress;
                    max_pkt_in = ep->wMaxPacketSize;
                } else if (xfer_type == LIBUSB_TRANSFER_TYPE_INTERRUPT && dir_in) {
                    ep_int = ep->bEndpointAddress;
                    max_pkt_int = ep->wMaxPacketSize;
                }
            }

            const uint8_t *extra = alt->extra;
            int rem = alt->extra_length;
            while (rem >= 2) {
                uint8_t dlen = extra[0];
                uint8_t dtype = extra[1];
                if (dlen < 2 || dlen > rem) break;
                if (dtype == CCID_DESC_TYPE && dlen >= 54) {
                    ccid_desc = extra;
                    ccid_desc_len = dlen;
                    break;
                }
                extra += dlen;
                rem -= dlen;
            }
        }
    }

    printf("ep_bulk_out=0x%02x wMaxPacketSize=%u\n", ep_out, max_pkt_out);
    printf("ep_bulk_in=0x%02x wMaxPacketSize=%u\n", ep_in, max_pkt_in);
    printf("ep_interrupt_in=0x%02x wMaxPacketSize=%u\n", ep_int, max_pkt_int);

    if (!ccid_desc) {
        fprintf(stderr, "ERROR: CCID class descriptor 0x21 not found.\n");
        libusb_free_config_descriptor(cfg);
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx);
        return 1;
    }

    uint32_t dw_features = rd_le32(ccid_desc + 40);
    uint32_t dw_max_ccid_msg_len = rd_le32(ccid_desc + 44);
    printf("ccid_descriptor_0x21_hex=");
    print_hex(ccid_desc, ccid_desc_len);
    printf("\n");
    printf("bcdCCID=0x%04x\n", rd_le16(ccid_desc + 2));
    printf("bMaxSlotIndex=%u\n", ccid_desc[4]);
    printf("bVoltageSupport=0x%02x\n", ccid_desc[5]);
    printf("dwProtocols=0x%08x\n", rd_le32(ccid_desc + 6));
    printf("dwDefaultClock=%u\n", rd_le32(ccid_desc + 10));
    printf("dwMaximumClock=%u\n", rd_le32(ccid_desc + 14));
    printf("dwDataRate=%u\n", rd_le32(ccid_desc + 19));
    printf("dwMaxDataRate=%u\n", rd_le32(ccid_desc + 23));
    printf("dwMaxIFSD=%u\n", rd_le32(ccid_desc + 28));
    printf("dwSynchProtocols=0x%08x\n", rd_le32(ccid_desc + 32));
    printf("dwMechanical=0x%08x\n", rd_le32(ccid_desc + 36));
    printf("dwFeatures=0x%08x\n", dw_features);
    printf("ccid_exchange_mode=%s\n", exchange_mode_name(dw_features));
    printf("dwMaxCCIDMessageLength=%u\n", dw_max_ccid_msg_len);
    printf("bClassGetResponse=0x%02x\n", ccid_desc[48]);
    printf("bClassEnvelope=0x%02x\n", ccid_desc[49]);
    printf("bPINSupport=0x%02x\n", ccid_desc[52]);
    printf("bMaxCCIDBusySlots=%u\n", ccid_desc[53]);

    libusb_device_handle *handle = NULL;
    rc = libusb_open(target, &handle);
    if (rc != 0) {
        printf("usb_claim_status=open_failed (%s)\n", libusb_strerror(rc));
        libusb_free_config_descriptor(cfg);
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx);
        return 0;
    }

    rc = libusb_claim_interface(handle, ccid_iface);
    if (rc != 0) {
        printf("usb_claim_status=claim_failed (%s)\n", libusb_strerror(rc));
        libusb_close(handle);
        libusb_free_config_descriptor(cfg);
        libusb_free_device_list(devs, 1);
        libusb_exit(ctx);
        return 0;
    }

    printf("usb_claim_status=claimed\n");
    uint8_t seq = 1;
    uint8_t resp[2048];
    int resp_len = 0, pkts = 0;
    int pkt_lens[32];

    /* Power On (PC_to_RDR_IccPowerOn 0x62, bPowerSelect = 0x00 auto) */
    rc = ccid_exchange_block(handle, ep_out, ep_in, 0x62, NULL, 0, 0x00, &seq,
                             resp, sizeof(resp), &resp_len, &pkts, pkt_lens, 32);
    if (rc == 0 && resp_len >= 10) {
        printf("libusb_atr_hex=");
        print_hex(resp + 10, resp_len - 10);
        printf("\n");
    } else {
        printf("libusb_atr_error=%s\n", libusb_strerror(rc));
    }

    /* Strictly read-only 64-byte-multiple ZLP check in Short/Extended APDU mode */
    uint32_t mode = dw_features & 0x00070000U;
    if ((mode == 0x00020000U || mode == 0x00040000U) && max_pkt_in > 0) {
        const uint8_t select_schsm[] = {
            0x00, 0xA4, 0x04, 0x0C, 0x0B,
            0xE8, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xC3, 0x1F, 0x02, 0x01
        };
        rc = ccid_exchange_block(handle, ep_out, ep_in, 0x6F, select_schsm,
                                 sizeof(select_schsm), 0x00, &seq, resp,
                                 sizeof(resp), &resp_len, &pkts, pkt_lens, 32);
        if (rc == 0 && resp_len >= 12 && resp[resp_len - 2] == 0x90 && resp[resp_len - 1] == 0x00) {
            /* Request exact wMaxPacketSize (e.g. 64) byte CCID response:
             * 10-byte CCID header + (max_pkt_in - 12) payload + 2-byte SW = max_pkt_in.
             * Try ENUMERATE OBJECTS (80 58 00 00 Le) first; if shorter, try EF.2F02.
             */
            uint8_t le = (max_pkt_in > 12 && max_pkt_in <= 255) ? (uint8_t)(max_pkt_in - 12) : 0x34;
            uint8_t enum_apdu[] = { 0x80, 0x58, 0x00, 0x00, le };
            rc = ccid_exchange_block(handle, ep_out, ep_in, 0x6F, enum_apdu,
                                     sizeof(enum_apdu), 0x00, &seq, resp,
                                     sizeof(resp), &resp_len, &pkts, pkt_lens, 32);
            /* If ENUMERATE returned fewer bytes than 64, fall back to reading a CE/C4/2F02 EF with exact Le. */
            if (rc == 0 && resp_len != (int)max_pkt_in && resp_len >= 14) {
                /* Pick first FID from enumerate response if available */
                uint8_t fid_hi = resp[10];
                uint8_t fid_lo = resp[11];
                uint8_t read_apdu[] = { 0x00, 0xB1, fid_hi, fid_lo, 0x04, 0x54, 0x02, 0x00, 0x00, le };
                rc = ccid_exchange_block(handle, ep_out, ep_in, 0x6F, read_apdu,
                                         sizeof(read_apdu), 0x00, &seq, resp,
                                         sizeof(resp), &resp_len, &pkts, pkt_lens, 32);
            }
            if (rc == 0 && max_pkt_in > 0 && (resp_len % (int)max_pkt_in) == 0) {
                uint8_t zlp_buf[64];
                int zlp_len = -1;
                int zrc = libusb_bulk_transfer(handle, ep_in, zlp_buf, sizeof(zlp_buf), &zlp_len, 250);
                printf("zlp_test_total_bytes=%d\n", resp_len);
                printf("zlp_test_packet_count=%d\n", pkts);
                if (zrc == 0 && zlp_len == 0) {
                    printf("zlp_trailing_zero_packet=true\n");
                } else if (zrc == LIBUSB_ERROR_TIMEOUT) {
                    printf("zlp_trailing_zero_packet=false (timeout after 250ms)\n");
                } else {
                    printf("zlp_trailing_zero_packet=other (rc=%s, len=%d)\n", libusb_strerror(zrc), zlp_len);
                }
            } else {
                printf("zlp_test_status=skipped (resp_len=%d, max_pkt_in=%u, rc=%s)\n",
                       resp_len, max_pkt_in, libusb_strerror(rc));
            }
        } else {
            printf("zlp_test_status=select_failed (rc=%s)\n", libusb_strerror(rc));
        }
    } else {
        printf("zlp_test_status=skipped_non_apdu_mode (dwFeatures=0x%08x)\n", dw_features);
    }

    /* Always Power Off (0x63) before releasing interface */
    ccid_exchange_block(handle, ep_out, ep_in, 0x63, NULL, 0, 0x00, &seq,
                        resp, sizeof(resp), &resp_len, &pkts, pkt_lens, 32);

    libusb_release_interface(handle, ccid_iface);
    libusb_close(handle);
    libusb_free_config_descriptor(cfg);
    libusb_free_device_list(devs, 1);
    libusb_exit(ctx);
    return 0;
}
EOF

CFLAGS="$(pkg-config --cflags libusb-1.0)"
LDFLAGS="$(pkg-config --libs libusb-1.0)"
# shellcheck disable=SC2086
clang -Wall -Wextra -O2 $CFLAGS "$TMP_DIR/ccid_probe.c" $LDFLAGS -o "$TMP_DIR/ccid_probe"

echo "==> Step 2: Probe USB CCID descriptor 0x21"
PROBE_OUT="$TMP_DIR/ccid_probe.txt"
if ! "$TMP_DIR/ccid_probe" > "$PROBE_OUT"; then
    cat "$PROBE_OUT" >&2 || true
    echo "Plug in exactly one Nitrokey HSM 2 (VID 0x20A0, PID 0x4230) and re-run." >&2
    exit 1
fi

echo "==> Step 3: Read-only OpenSC reader, ATR, and PKCS#15 public EF capture (zero PIN verify)"
READERS_OUT="$TMP_DIR/readers.txt"
ATR_OUT="$TMP_DIR/atr.txt"
SC_HSM_OUT="$TMP_DIR/sc_hsm_status.txt"
OPENSC_LOG="$TMP_DIR/opensc_debug.log"

opensc-tool -l > "$READERS_OUT" 2>&1 || true
opensc-tool --atr > "$ATR_OUT" 2>&1 || true
sc-hsm-tool > "$SC_HSM_OUT" 2>&1 || true

# Public object listing WITHOUT --login (zero PIN verify)
OPENSC_DEBUG=9 pkcs11-tool --module "$PKCS11_MODULE" -O > "$TMP_DIR/pkcs11_objects.txt" 2> "$OPENSC_LOG" || true

# CRITICAL SAFETY CHECK: verify zero INS_VERIFY with PIN bytes (Lc > 0) occurred.
if python3 - "$OPENSC_LOG" <<'PY'
import re, sys
with open(sys.argv[1], "r", errors="replace") as f:
    text = f.read()
# Match Outgoing APDU header lines followed by hex lines starting with 00 20 00 81 <lc != 00>
lines = text.splitlines()
for i, line in enumerate(lines):
    if "Outgoing APDU" in line and i + 1 < len(lines):
        nxt = lines[i + 1].strip().lower()
        m = re.match(r"^00\s+20\s+00\s+81\s+([0-9a-f]{2})\b", nxt)
        if m and m.group(1) != "00":
            print("ABORT: Detected non-empty INS_VERIFY APDU in log!", file=sys.stderr)
            sys.exit(1)
sys.exit(0)
PY
then
    :
else
    exit 1
fi

{
    echo "# Nitrokey HSM 2 Phase 0 CCID & ATR Capture (Read-Only)"
    echo "# Captured at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo ""
    echo "## libusb CCID Descriptor (0x21) & ZLP Probe"
    cat "$PROBE_OUT"
    echo ""
    echo "## opensc-tool -l"
    cat "$READERS_OUT"
    echo ""
    echo "## opensc-tool --atr"
    cat "$ATR_OUT"
    echo ""
    echo "## sc-hsm-tool (read-only status)"
    cat "$SC_HSM_OUT"
} > "$OUT_DIR/ccid_descriptor.txt"

echo "==> Step 4: Extract EF.2F02, EF.C4xx, EF.CExx golden hex vectors from OPENSC_DEBUG=9"
python3 - "$OPENSC_LOG" "$OUT_DIR" <<'PY'
import os
import re
import sys

log_path, out_dir = sys.argv[1], sys.argv[2]

with open(log_path, "r", errors="replace") as f:
    lines = f.read().splitlines()

# Parse Outgoing / Incoming APDU byte sequences from OPENSC_DEBUG=9
apdus = []
cur_dir = None
cur_bytes = []

def flush():
    global cur_dir, cur_bytes
    if cur_dir and cur_bytes:
        apdus.append((cur_dir, bytes(cur_bytes)))
    cur_dir = None
    cur_bytes = []

for line in lines:
    if "Outgoing APDU (" in line:
        flush()
        cur_dir = "OUT"
        continue
    if "Incoming APDU (" in line:
        flush()
        cur_dir = "IN"
        continue
    if cur_dir is not None:
        # OpenSC hex lines look like: "00 B1 2F 02 04 54 02 00 00 00 .." or pure hex pairs
        hex_part = line.split("  ")[0] if "  " in line else line
        tokens = re.findall(r"\b([0-9a-fA-F]{2})\b", hex_part)
        if tokens:
            cur_bytes.extend(int(t, 16) for t in tokens)
        else:
            flush()
flush()

# Reconstruct READ BINARY (00 B1 <fid_hi> <fid_lo> 04 54 02 <off_hi> <off_lo> [Le])
# including optional 61 XX -> 00 C0 00 00 XX GET RESPONSE chaining.
files = {}
pending_read = None
pending_get_resp = None

for direction, data in apdus:
    if direction == "OUT":
        if len(data) >= 9 and data[0] == 0x00 and data[1] == 0xB1 and data[4] == 0x04 and data[5] == 0x54 and data[6] == 0x02:
            fid = f"{data[2]:02x}{data[3]:02x}"
            offset = (data[7] << 8) | data[8]
            pending_read = (fid, offset)
            pending_get_resp = None
        elif len(data) >= 5 and data[0] == 0x00 and data[1] == 0xC0 and pending_get_resp is not None:
            pending_read = pending_get_resp
            pending_get_resp = None
        else:
            pending_read = None
            pending_get_resp = None
    elif direction == "IN" and pending_read is not None and len(data) >= 2:
        fid, offset = pending_read
        sw1, sw2 = data[-2], data[-1]
        payload = data[:-2]
        if payload and ((sw1 == 0x90 and sw2 == 0x00) or (sw1 == 0x62 and sw2 == 0x82) or sw1 == 0x61):
            buf = files.setdefault(fid, bytearray())
            end = offset + len(payload)
            if len(buf) < end:
                buf.extend(b"\x00" * (end - len(buf)))
            buf[offset:end] = payload
            if sw1 == 0x61:
                pending_get_resp = (fid, end)
        elif sw1 == 0x61:
            pending_get_resp = (fid, offset)
        pending_read = None

def write_hex(name, raw_bytes):
    path = os.path.join(out_dir, name)
    with open(path, "w") as f:
        f.write(raw_bytes.hex() + "\n")
    return path

if "2f02" in files:
    write_hex("ef_2f02.hex", bytes(files["2f02"]))
    print(f"Wrote ef_2f02.hex ({len(files['2f02'])} bytes)")
else:
    print("WARNING: EF.2F02 not observed in OPENSC_DEBUG=9 log.")

# Minimal ASN.1 TLV scanner for EF.C4xx classification (CKA_ID, UTF-8 label, secp256k1 OID)
OID_SECP256K1_DER = bytes.fromhex("06052b8104000a")

def parse_ef_c4_info(raw):
    # Look for CommonObjectAttributes label (UTF8String 0x0C) and OCTET STRING (0x04) CKA_ID.
    labels = []
    octet_strings = []
    i = 0
    while i + 2 <= len(raw):
        tag = raw[i]
        lbyte = raw[i + 1]
        if lbyte & 0x80:
            nlen = lbyte & 0x7F
            if nlen == 0 or i + 2 + nlen > len(raw):
                i += 1
                continue
            length = int.from_bytes(raw[i + 2 : i + 2 + nlen], "big")
            hdr = 2 + nlen
        else:
            length = lbyte
            hdr = 2
        val_start = i + hdr
        val_end = val_start + length
        if val_end <= len(raw):
            val = raw[val_start:val_end]
            if tag == 0x0C:
                try:
                    labels.append(val.decode("utf-8"))
                except UnicodeDecodeError:
                    pass
            elif tag == 0x04 and len(val) <= 8:
                octet_strings.append(val)
        i += 1
    is_ec = (raw[:1] == b"\xA0")
    has_secp256k1 = OID_SECP256K1_DER in raw
    return {
        "is_ec_private_key": is_ec,
        "labels": labels,
        "short_octets": octet_strings,
        "has_secp256k1": has_secp256k1,
    }

c4_fids = sorted(fid for fid in files if fid.startswith("c4"))
ce_fids = sorted(fid for fid in files if fid.startswith("ce"))

for fid in c4_fids + ce_fids:
    write_hex(f"ef_{fid}.hex", bytes(files[fid]))
    print(f"Wrote ef_{fid}.hex ({len(files[fid])} bytes)")

# Try matching Phase 0 canonical fixture names:
# - ef_c4_id0.hex / ef_ce_id0.hex
# - ef_c4_id20_utf8.hex / ef_ce_id20_utf8.hex
# - ef_c4_non_secp256k1.hex
matched_id0 = False
matched_id20_utf8 = False
matched_non_secp = False

for fid in c4_fids:
    raw = bytes(files[fid])
    info = parse_ef_c4_info(raw)
    suffix = fid[2:]
    ce_fid = "ce" + suffix
    if not info["is_ec_private_key"] or not info["has_secp256k1"]:
        if not matched_non_secp:
            write_hex("ef_c4_non_secp256k1.hex", raw)
            matched_non_secp = True
            print(f"Matched ef_c4_non_secp256k1.hex <- EF.{fid.upper()}")
    if b"\x00" in info["short_octets"] and not matched_id0:
        write_hex("ef_c4_id0.hex", raw)
        if ce_fid in files:
            write_hex("ef_ce_id0.hex", bytes(files[ce_fid]))
        matched_id0 = True
        print(f"Matched ef_c4_id0.hex <- EF.{fid.upper()}")
    has_non_ascii = any(any(ord(ch) > 127 for ch in lbl) for lbl in info["labels"])
    if b"\x14" in info["short_octets"] and has_non_ascii and not matched_id20_utf8:
        write_hex("ef_c4_id20_utf8.hex", raw)
        if ce_fid in files:
            write_hex("ef_ce_id20_utf8.hex", bytes(files[ce_fid]))
        matched_id20_utf8 = True
        print(f"Matched ef_c4_id20_utf8.hex <- EF.{fid.upper()}")

print("")
print("Phase 0 Golden Fixture Checklist:")
print(f"  ef_2f02.hex:              {'OK' if '2f02' in files else 'MISSING'}")
print(f"  CKA_ID=0 (id0):           {'OK' if matched_id0 else 'MISSING (create/verify CKA_ID=0 key on HSM)'}")
print(f"  CKA_ID=20 UTF-8 label:    {'OK' if matched_id20_utf8 else 'MISSING (create/verify CKA_ID=20 + non-ASCII label on HSM)'}")
print(f"  Non-secp256k1 object:     {'OK' if matched_non_secp else 'MISSING (create/verify non-secp256k1/RSA key on HSM)'}")
PY

echo ""
echo "==> Phase 0 read-only capture complete: $OUT_DIR"
ls -la "$OUT_DIR"
