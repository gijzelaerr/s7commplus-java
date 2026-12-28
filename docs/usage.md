# Usage guide

All operations live on `io.github.gijzelaerr.s7commplus.Client`. A client holds one session;
close it (or use try-with-resources) when you are done. Methods throw `IOException`, usually an
`S7CommPlusException` subclass, when the connection or the PLC fails.

> Test only against an isolated, non-safety-critical controller. On real PLCs it
> has been tested with reads only.

## Connecting

```java
try (Client client = new Client()) {
    client.connect("192.168.1.10", 102);
    System.out.println(client.deviceInfo()); // order number, firmware, module name
}
```

The client picks the session type from what the PLC offers:

| PLC firmware | Session |
| --- | --- |
| S7-1200 before V4.3, S7-1500 before V2.9 | V1 with the SessionKey handshake (frames sealed with HMAC-SHA256) |
| S7-1200 from V4.3, S7-1500 from V2.9 | TLS 1.3 (V2/V3), when you pass `TlsOptions` |

`Connection.Options` sets timeouts and TLS:

```java
Connection.Options options = new Connection.Options()
        .timeout(5000)          // connect and session setup, milliseconds
        .requestTimeout(10000)  // each request afterwards
        .exploreTimeout(30000); // browsing, which large programs answer slowly
client.connect("192.168.1.10", 102, options);
```

`client.connectionType(IsoTcpTransport.ConnectionType.PG)` connects as a programming device
instead of an HMI.

The client asks the PLC for no ServerSession.Role. `options.sessionRole(1L)` asks for the role of TIA
Portal, which earlier versions always did; an S7-1200 was reported to refuse the client then while TIA
Portal is online.

### TLS

```java
TlsOptions tls = new TlsOptions().caCertificates(Path.of("plc-ca.pem"));
client.connect("192.168.1.10", 102, new Connection.Options().tls(tls));
```

The certificate must chain to that CA and name the host or IP address given to `connect`.

Without a CA or a pinned fingerprint the PLC's certificate is not verified, as in s7commplus
(PLCs present self-signed certificates). Pin it instead with
`new TlsOptions().pinnedFingerprint(hex)`; `client.peerCertificateFingerprint()` returns the
fingerprint of the certificate the PLC presented on a first, trusted connection.
`TlsOptions.clientCertificate(cert, key)` adds a client certificate.

### Passwords

```java
client.connect("192.168.1.10", 102, options, "secret", null);       // access-level password
client.connect("192.168.1.10", 102, options, "secret", "operator"); // user management (UMAC), TLS only
client.authenticate("secret", null);                                // later, on a TLS session
```

On a V1 session the password goes with the SessionKey legitimation. On TLS the newer
legitimation needs the TLS exporter secret, which the JDK provides from Java 25. On Java 17 to 24
add BouncyCastle's TLS library, an optional dependency:

```xml
<dependency>
  <groupId>org.bouncycastle</groupId>
  <artifactId>bctls-jdk18on</artifactId>
  <version>1.87</version>
</dependency>
```

`TlsOptions.bouncyCastle(true|false)` forces the choice. Without either, TLS sessions and the
legacy legitimation still work.

## Data blocks and areas

```java
byte[] bytes = client.dbRead(1, 0, 16);
client.dbWrite(1, 4, new byte[] {0, 42});

List<byte[]> many = client.dbReadMulti(List.of(
        new Client.DbRange(1, 0, 4),
        new Client.DbRange(2, 10, 2)));

byte[] markers = client.readArea(Protocol.Ids.NATIVE_THE_M_AREA_RID, 0, 8);
```

Multi-item requests are split to fit the PLC's limits: `maxItemsPerRequest` (50) items and
`maxRequestBytes` (900) bytes per request by default. A read has up to `maxParallel` (8) of them on
their way at once; writes go one at a time. Over a VPN, that took
reading 800 values from 3325 to 743 ms on an S7-1512SP, from 3187 to 469 ms on an S7-1511-1 (TLS) and
from 5658 to 2729 ms on an S7-1215C.

## Tags and typed values

`browse()` lists the tags of the data blocks (with optimized access too) and of the I, Q and M
areas, with their types and addresses:

```java
for (Tag tag : client.browse()) {
    System.out.println(tag.name() + " " + tag.dataType());
}
```

Read and write by name, as raw bytes or as Java values:

```java
Object speed = client.readValue("Motor.Speed");    // Long, Float, Double, Boolean, String, java.time...
client.writeValue("Motor.Setpoint", 1500);
Map<String, Object> recipe = (Map<String, Object>) client.readValue("Recipe"); // structs as maps
List<Object> values = client.readValues(List.of("Motor.Speed", "Motor.Running"));

byte[] raw = client.readTag("Motor.Speed");
```

BOOL maps to `Boolean`; integers to `Long` (`BigInteger` for LWORD and ULINT); REAL to `Float`
and LREAL to `Double`; strings to `String`; DATE, TIME and TIME_OF_DAY to `LocalDate`, `Duration`
and `LocalTime`; DATE_AND_TIME, LDT and DTL to `LocalDateTime`; structs to `Map` and arrays to
`List`. The `Values` Javadoc lists every type.

After a download to the PLC, `refreshCachesIfProgramChanged()` rebrowses; `autoRefreshTags(true)`
does so automatically when a name is unknown or a read fails.

### Program information

```java
List<Client.ProgramObject> dbs = client.listDatablocks();
BlockProperties props = client.blockProperties("Motor");   // sizes, times, title, comment
Comments comments = client.getComments();
String text = comments.find("Motor.Speed", "en-US");       // TIA Portal comments, per language
```

Comments and block interface descriptions arrive zlib-compressed against Siemens preset
dictionaries. Those dictionaries come from thomas-v2/S7CommPlusDriver under the LGPL-3.0, so they
are not in the main jar. Add them as a second dependency:

```xml
<dependency>
  <groupId>io.github.gijzelaerr</groupId>
  <artifactId>s7commplus</artifactId>
  <version>0.3.0</version>
  <classifier>zlib-dicts</classifier>
</dependency>
```

or load them from a folder with `Blobs.loadDictionaries(Path.of("zlib_dicts"))`. Without them,
`getComments()` returns no comments and logs a warning once.

## Subscriptions

```java
long id = client.subscribeTags(List.of("Motor.Speed", "Motor.Running"));
Subscriptions.Notification n = client.receiveSubscriptionNotification(id, 5000);
byte[] speed = n.values().get(1L); // values are keyed by item position, from 1
client.deleteSubscription(id);
```

When nothing comes in time it throws `S7CommPlusException.TimeoutException` and the session stays
open. Other threads can use the connection during the wait.

`addSubscriptionCallback(id, consumer)` delivers notifications to a callback instead.
`createSubscriptions(items)` spreads many items over several subscriptions.

## Alarms

```java
List<Alarms.Alarm> active = client.readAlarms(List.of(1033L)); // texts in en-US
long alarmSub = client.createAlarmSubscription();
Alarms.Notification event = client.receiveAlarmNotification(List.of(1033L), 5000);
```

## CPU

```java
String state = client.getCpuState();                      // "RUN", "STOP", ...
PlcInfo.Identification id = client.readIdentification(); // I&M data, module name
Instant now = client.getPlcTime();
client.setPlcTime(Instant.now());
client.setPlcOperatingState(PlcInfo.STOP, 5000);          // and PlcInfo.RUN
```

## Reconnecting

`reconnect()` opens a new session with the parameters and password of the last `connect` (or
`authenticate`), and
`resubscribe()` recreates the subscriptions the old session lost. With `autoReconnect(true)` a
read that finds the connection lost reconnects and runs once more. Writes are never retried.

## Session information

After connecting: `sessionId()`, `protocolVersion()`, `tlsActive()`, `securedSession()`,
`serverSessionRoles()`, `sessionOmsVersion()`, `deviceInfo()`, `protectionLevel()` and
`sessionKeyFingerprint()`.

## Not implemented

Block upload and download, as in s7commplus.
