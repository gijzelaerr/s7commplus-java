# s7commplus-java

[![CI](https://github.com/gijzelaerr/s7commplus-java/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-java/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A pure-Java client for the Siemens S7CommPlus protocol, used by S7-1200 and S7-1500 PLCs.
It needs Java 17 or newer and has no required runtime dependencies.

It is a port of the Python [s7commplus](https://github.com/gijzelaerr/s7commplus-python) client,
with the same features: plain, SessionKey and TLS sessions, password legitimation, data block and
tag access, browsing, typed values, subscriptions, alarms, and CPU state, identification and
clock. Its decoders are checked against the
[s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean) conformance corpus.

> **Unofficial and untested on real hardware.** This library has only been tested against the
> s7commplus emulator. Use it only with an isolated, non-safety-critical controller.

## Install

Maven:

```xml
<dependency>
  <groupId>io.github.gijzelaerr</groupId>
  <artifactId>s7commplus</artifactId>
  <version>0.1.0</version>
</dependency>
```

Gradle:

```kotlin
implementation("io.github.gijzelaerr:s7commplus:0.1.0")
```

## Example

```java
import io.github.gijzelaerr.s7commplus.Client;

try (Client client = new Client()) {
    client.connect("192.168.1.10", 102);
    byte[] data = client.dbRead(1, 0, 4);
    client.dbWrite(1, 0, new byte[] {1, 2, 3, 4});
    Object speed = client.readValue("Motor.Speed"); // a name that browse() lists
}
```

## Documentation

- [Usage guide](docs/usage.md): connecting, TLS, reading and writing, tags, subscriptions, alarms
- [API reference](https://javadoc.io/doc/io.github.gijzelaerr/s7commplus) (Javadoc)
- [Development](docs/development.md): building, the emulator tests and the conformance corpus
- [Releasing](docs/releasing.md)

## License

MIT. The V1 SessionKey code derives from [HarpoS7](https://github.com/bonk-dev/HarpoS7) (MIT, see
[LICENSE-HarpoS7](LICENSE-HarpoS7)).

The zlib preset dictionaries that `getComments()` and block interface descriptions need come from
thomas-v2/S7CommPlusDriver under the LGPL-3.0, so they ship in a separate, optional artifact
(classifier `zlib-dicts`, see the [usage guide](docs/usage.md#program-information)); the main jar
is MIT only.
