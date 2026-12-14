# s7commplus-java

An unofficial Java 17+ implementation of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), with no runtime dependencies. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** in progress. The codecs (VLQ, PValues, object trees, type-information lists,
subscription and alarm notifications, legitimation replies) pass every kind of the corpus.
The client connects over plain S7CommPlus V1, over TLS (V2), and with the V1 SessionKey
handshake that S7-1200 before FW V4.3 and S7-1500 before FW V2.9 require (V3 frames
sealed with HMAC-SHA256, IntegrityIds, key renewal every 25 minutes, the post-handshake
password legitimation, and probing of the bundled keys when a PLC advertises none). It
reads and writes data blocks (single and multi-item), lists data blocks and legitimates
TLS sessions with a password (legacy and new; the new one needs JDK 25, or BouncyCastle
on Java 17 to 24). It browses the tags of data blocks and the native areas
(`browse()`, from the type-info container), and reads and writes them by name
(`readTags`, `writeTags`; `refreshCachesIfProgramChanged` rebrowses after a download, and
`autoRefreshTags(true)` checks on an unknown name or a failed read) or by LID path (`readSymbolicMulti`, `writeSymbolicMulti`),
and as Java values (`readValue`, `writeValue`): numbers, strings, `java.time` dates, times
and durations, and whole structs, arrays and DTLs as maps, lists and `LocalDateTime`s
(`Values`, checked against s7commplus `values`). It reads the properties TIA Portal shows
for a block (`blockProperties`: sizes, times, title, comment, header, data block kind) and
decompresses the zlib-compressed XML metadata PLCs send (`Blobs`, `exploreXml`); the 19 preset
dictionaries in `zlib_dicts/` come from thomas-v2/S7CommPlusDriver under the LGPL-3.0 (see
its `NOTICE-S7CommPlusDriver`). It reads the comments TIA Portal keeps on variables, in
every language, keyed by the names `browse()` returns (`getComments`, `Comments.find` falls
back from an element to its array). Batches are split over requests by item count and frame size (`maxItemsPerRequest`,
`maxRequestBytes`, 50 and 900 bytes by default, as in s7commplus). It creates data change
subscriptions (`createSubscription`, `subscribeTags`; `createSubscriptions` spreads many items
over several) and
receives their notifications, replenishing credits, and reads the current alarms
(`readAlarms`) or subscribes to alarm events (`createAlarmSubscription`,
`receiveAlarmNotification`), with texts and associated values. It reads the CPU state,
identification (I&M records, module name) and clock, sets the clock, and switches the
CPU between STOP and RUN. `reconnect()` rebuilds the session with the parameters and password
of the last connect and `resubscribe()` recreates the data subscriptions lost with it; with
`autoReconnect(true)` a read (never a write) that finds the connection lost reconnects and runs
once more, as in s7commplus. It reports what the PLC sent at connect: `deviceInfo()` (order
number, firmware, module name and family), `sessionOmsVersion()`, `securedSession()`,
`serverSessionRoles()`, `sessionKeyFingerprint()`, `peerCertificateFingerprint()` (for
`TlsOptions.pinnedFingerprint`). Block upload and download are not implemented, as in
s7commplus. It has been tested against the Python
s7commplus emulator only, never a real PLC. Do not connect this to production equipment:
test only against an isolated, non-safety-critical controller.

```java
import io.github.gijzelaerr.s7commplus.Client;

try (Client client = new Client()) {
    client.connect("192.168.1.10", 102);
    byte[] data = client.dbRead(1, 0, 4);
    client.dbWrite(1, 0, new byte[] {1, 2, 3, 4});
}
```

For TLS pass `new Connection.Options().tls(new TlsOptions().caCertificates(path))` to
`connect`, and a password (and user name for a UMAC login) to `connect` or `authenticate`.
Without TLS a password passed to `connect` is sent with the SessionKey legitimation.

## Build

```console
mvn verify
```

`EmulatorTest` runs the client against the Python s7commplus emulator
(`integration/emulator.py`), installed at the commit in `EMULATOR_PIN`:

```console
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus@$(cat EMULATOR_PIN)"
S7COMMPLUS_PYTHON=python S7COMMPLUS_REQUIRE_EMULATOR=1 mvn verify
```

Without the emulator those tests are skipped.

## Conformance

`CORPUS_PIN` is the lean-s7commplus commit whose `conformance/v1` corpus this library
must pass, and `CORPUS_KINDS` lists the decoder kinds it implements so far. CI runs:

```console
python lean-s7commplus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" java -cp target/classes io.github.gijzelaerr.s7commplus.DecodeOracle
```

A scheduled workflow opens a pull request when the corpus changes. A fix for a bug
starts as a corpus case in lean-s7commplus, so it fails here, in the other ports and in
s7commplus until each is fixed.

## TLS

S7CommPlus V2 and V3 derive a session secret with the TLS 1.3 exporter (label
`EXPERIMENTAL_OMS`), which the new password legitimation needs. The JDK can export
keying material from JDK 25 ([JDK-8341346](https://bugs.openjdk.org/browse/JDK-8341346)).
On Java 17 to 24, add BouncyCastle's TLS library, an optional dependency:

```xml
<dependency>
  <groupId>org.bouncycastle</groupId>
  <artifactId>bctls-jdk18on</artifactId>
  <version>1.87</version>
</dependency>
```

With it on the class path, TLS sessions without a client certificate run on
BouncyCastle's own TLS API, which exports the secret when the handshake completes
(BouncyCastle's JSSE provider cannot export it before JDK 25 either).
`TlsOptions.bouncyCastle(true|false)` forces the choice. Without it, TLS sessions and
the legacy legitimation still work. CI builds on Java 17 and 25 and runs the
BouncyCastle path on both.

## Licence

MIT. Code derived from Python s7commplus keeps its attribution. The V1 SessionKey code
(`io.github.gijzelaerr.s7commplus.sessionkey`) is ported from s7commplus, which ports it
from [HarpoS7](https://github.com/bonk-dev/HarpoS7) (MIT); its notice is in
`LICENSE-HarpoS7`. `integration/sessionkey_vectors.py` regenerates the known answers its
tests check, from Python s7commplus.
