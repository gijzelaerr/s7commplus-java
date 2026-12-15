/**
 * An unofficial client for the Siemens S7CommPlus protocol, which S7-1200 and S7-1500 PLCs speak.
 *
 * <p>{@link io.github.gijzelaerr.s7commplus.Client} is the entry point: it connects (plain V1,
 * V1 with the SessionKey handshake, or TLS), reads and writes data blocks and tags, browses the
 * program, subscribes to data changes and alarms, and reads the CPU state, identification and
 * clock. {@link io.github.gijzelaerr.s7commplus.Connection.Options} and
 * {@link io.github.gijzelaerr.s7commplus.TlsOptions} configure the session. Failures raise
 * {@link io.github.gijzelaerr.s7commplus.S7CommPlusException} or one of its subclasses.
 *
 * <p>The other public classes are the wire codecs the client is built on. Their decoders take
 * untrusted bytes and are checked against the lean-s7commplus conformance corpus.
 *
 * <p>Test this library only against an isolated, non-safety-critical controller.
 */
package io.github.gijzelaerr.s7commplus;
