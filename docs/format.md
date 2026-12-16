# .ipgo format v1

Single-file IP geolocation database. IPv4 and IPv6 ranges in one file.
All integers are little-endian unless noted. IP addresses in indexes are
big-endian byte strings.

## Layout

```text
Header (128 bytes)
Manifest section
Dictionary sections x4 (country, region, city, ISP)
Tuple section
IPv4 index section
IPv4 blocks section
IPv6 index section
IPv6 blocks section
Footer (8 bytes)
```

## Header

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `IPGO` |
| 4 | 2 | format version (1) |
| 6 | 2 | schema version (1) |
| 8 | 8 | build time, Unix seconds |
| 16 | 8 | IPv4 row count |
| 24 | 8 | IPv6 row count |
| 32 | 8 | tuple count |
| 40 | 80 | 10 section offsets, u64 each, in layout order |
| 120 | 8 | reserved |

## Manifest

u32 length followed by UTF-8 JSON: version, build_time, sources,
ipv4_rows, ipv6_rows, optional attribution.

## Dictionary

u32 count, then count+1 u32 offsets, then the concatenated string bytes.
String `i` is `bytes[offsets[i]:offsets[i+1]]`. Empty string means
unknown.

## Tuples

Fixed 9 bytes per tuple, addressed directly by tuple ID:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | country dictionary ID |
| 1 | 2 | region dictionary ID |
| 3 | 3 | city dictionary ID |
| 6 | 3 | ISP dictionary ID |

Dictionary size limits in v1: country 256, region 65536,
city and ISP 16777216 each.

## Index

u32 block count, then per block: first IP of the block (4 or 16 bytes)
and u64 absolute file offset of the block data. Blocks hold 1024 rows
except the last per family.

## Blocks

Rows in strictly increasing IP order. A row covers
`[ip_from, next_row_ip_from - 1]`.

IPv4 row: uvarint delta from the previous row's ip_from (0 for the first
row in a block, whose ip_from is in the index), then uvarint tuple ID.

IPv6 row: one length byte `n`, then `n` big-endian delta bytes (n=0 for
the first row in a block), then uvarint tuple ID.

## Footer

u32 CRC-32C (Castagnoli) of every preceding byte, then magic `IPGE`.

## Lookup

Binary search the block index for the last block whose first IP is not
greater than the target, then decode that block's rows in order.
IPv4-mapped IPv6 addresses are looked up in the IPv4 section.
