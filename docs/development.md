# Development

## Build and test

```console
mvn verify
```

This compiles with `-Xlint:all -Werror`, runs the unit tests, and builds the jar, the sources
jar and the Javadoc jar. CI builds on Java 17 and 25, on Linux, Windows and macOS.

### Emulator tests

`EmulatorTest` runs the client against the emulator of the Python
[s7commplus](https://github.com/gijzelaerr/s7commplus-python) package
(`integration/emulator.py`), installed at the commit in `EMULATOR_PIN`:

```console
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus-python@$(cat EMULATOR_PIN)"
S7COMMPLUS_PYTHON=python S7COMMPLUS_REQUIRE_EMULATOR=1 mvn verify
```

Without `S7COMMPLUS_REQUIRE_EMULATOR` those tests are skipped when Python or the package is
missing. Several tests compare the Java output with the Python client's output for the same
emulator session (`integration/*.py`).

### Known-answer vectors

Some test resources are generated from the Python package, so that the Java code is checked
byte for byte against it. Regenerate them after moving `EMULATOR_PIN`:

| Resource (`src/test/resources`) | Script |
| --- | --- |
| `sessionkey_vectors.txt` | `integration/sessionkey_vectors.py` |
| `values.tsv` | `integration/value_vectors.py` |
| `block_properties.txt` | `integration/block_property_vectors.py` |
| `comments.txt` | `integration/comment_vectors.py` |
| `request_plans.txt` | `integration/request_plan_vectors.py` |
| `devices.tsv` (main resources) | `integration/device_table.py` |

## Conformance corpus

`CORPUS_PIN` is the [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean) commit whose
`conformance/v1` corpus this library must pass; `CORPUS_KINDS` lists the decoder kinds it
implements. CI runs:

```console
git clone https://github.com/gijzelaerr/s7commplus-lean .corpus
git -C .corpus checkout "$(cat CORPUS_PIN)"
python .corpus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" \
    java -cp target/classes io.github.gijzelaerr.s7commplus.DecodeOracle
```

The `Corpus bump` workflow opens a pull request each day the corpus changes. A protocol bug is
fixed by adding a corpus case in s7commplus-lean first: it then fails here, in the other ports and
in s7commplus until each is fixed.

## Code layout

- `Client`: the public operations
- `Connection`, `IsoTcpTransport`, `PlainLink`, `TlsLink`, `BcTlsLink`, `SecureLink`: the session,
  TPKT/COTP, TLS inside COTP, and V3 integrity
- `Vlq`, `PValue`, `ObjectTree`, `TypeInfo`, `Notification`, `AlarmNotification`, ...: wire
  codecs over the bounded `ByteReader`, which never reads past its end
- `sessionkey`: the V1 SessionKey handshake, ported from s7commplus (HarpoS7-derived)

## Stress test

`integration/stress.py` puts the client behind a proxy that delays, drops, repeats and damages the replies of the
s7commplus emulator, and checks that it never hangs, crashes or returns data of the wrong size, and that it recovers
(CI runs it once a week, not on pull requests). `--session` is `plain`, `sessionkey` or `tls`:

```console
mvn -B -q test-compile dependency:copy-dependencies -DoutputDirectory=target/lib
python integration/stress.py --session tls -- java -cp 'target/classes:target/test-classes:target/lib/*' io.github.gijzelaerr.s7commplus.StressClient
```
