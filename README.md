# s7commplus-java

An unofficial Java 17+ implementation of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), with no runtime dependencies. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** in progress. The codecs (VLQ, PValues, object trees, type-information lists,
subscription and alarm notifications, legitimation replies) pass every kind of the corpus.
The client follows. Do not connect this to production equipment: test only
against an isolated, non-safety-critical controller.

## Build

```console
mvn verify
```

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
`EXPERIMENTAL_OMS`). The JDK can export keying material from JDK 25
([JDK-8341346](https://bugs.openjdk.org/browse/JDK-8341346)); on Java 17 to 24 the TLS
support, when added, will need BouncyCastle's TLS provider. CI builds on Java 17 and 25.

## Licence

MIT. Code derived from Python s7commplus keeps its attribution; the V1 SessionKey
code, when added, derives from HarpoS7 (MIT) and will carry its notice.
