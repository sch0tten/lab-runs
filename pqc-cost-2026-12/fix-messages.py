#!/usr/bin/env python3
"""Build the three FIX 4.4 messages the article counts: a limit order, its
acknowledgement and its fill. Prints each length in bytes, the total, and the
total once TLS 1.3 adds its 22 bytes of record overhead to each message.
All identifiers are made up."""

SOH = "\x01"
TLS_RECORD_OVERHEAD = 22  # 5-byte header, 1-byte content type, 16-byte AEAD tag


def fix(msgtype, fields, seq, sender, target, ts):
    body = SOH.join(
        [f"35={msgtype}", f"49={sender}", f"56={target}", f"34={seq}", f"52={ts}"]
        + [f"{k}={v}" for k, v in fields]
    ) + SOH
    head = f"8=FIX.4.4{SOH}9={len(body)}{SOH}"
    checksum = sum((head + body).encode()) % 256
    return head + body + f"10={checksum:03d}{SOH}"


ts = "20261211-14:30:00.123"
order = fix("D", [(11, "ORD-20261211-000417"), (1, "DESK7-ACCT01"), (21, 1), (55, "AAPL"),
                  (54, 1), (60, ts), (38, 1000), (40, 2), (44, "271.35"), (59, 0)],
            417, "DESK7", "BROKERX", ts)
ack = fix("8", [(37, "BX-88120417"), (11, "ORD-20261211-000417"), (17, "EX-000982113"),
                (150, 0), (39, 0), (1, "DESK7-ACCT01"), (55, "AAPL"), (54, 1), (38, 1000),
                (40, 2), (44, "271.35"), (59, 0), (151, 1000), (14, 0), (6, 0), (60, ts)],
          9311, "BROKERX", "DESK7", ts)
fill = fix("8", [(37, "BX-88120417"), (11, "ORD-20261211-000417"), (17, "EX-000982114"),
                 (150, "F"), (39, 2), (1, "DESK7-ACCT01"), (55, "AAPL"), (54, 1), (38, 1000),
                 (40, 2), (44, "271.35"), (59, 0), (32, 1000), (31, "271.34"), (151, 0),
                 (14, 1000), (6, "271.34"), (60, ts), (30, "XNAS")],
           9312, "BROKERX", "DESK7", ts)

messages = (("order", order), ("acknowledgement", ack), ("fill", fill))
for name, msg in messages:
    print(f"{name:16} {len(msg):4} bytes  {msg.replace(SOH, '|')}")
total = sum(len(m) for _, m in messages)
print(f"{'FIX total':16} {total:4} bytes")
print(f"{'inside TLS 1.3':16} {total + len(messages) * TLS_RECORD_OVERHEAD:4} bytes")

# Light in fibre, London to New York: 5,570 km great circle, refractive index 1.468.
km, c_fibre = 5570, 299792.458 / 1.468
print(f"London-New York  {km / c_fibre * 1000:.1f} ms one way, {2 * km / c_fibre * 1000:.1f} ms round trip")
