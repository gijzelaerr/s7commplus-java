"""Print the Python client's browse() of an emulator, one tab-separated line per tag.

The fields: name, access sequence, datatype, optimized address and bit, standard-access
address and bit, symbol CRC, string length and the array dimensions (lower:count, comma
separated). With --read NAME... it prints, after a line "--", each tag's read_tags() value
in hex, or "-" when the read failed. EmulatorTest compares the Java client with this.

usage: browse.py PORT [--read NAME...]
"""

import sys

from s7commplus import Client


def main() -> None:
    port = int(sys.argv[1])
    names = sys.argv[3:] if sys.argv[2:3] == ["--read"] else []
    client = Client()
    client.connect("127.0.0.1", port=port)
    try:
        for v in client.browse():
            dimensions = ",".join(f"{lower}:{count}" for lower, count in v["array_dimensions"])
            fields = [
                v["name"], v["access_sequence"], v["data_type"], v["opt_address"], v["opt_bitoffset"],
                v["nonopt_address"], v["nonopt_bitoffset"], v["symbol_crc"], v["string_length"], dimensions,
            ]
            print("\t".join(str(field) for field in fields))
        if names:
            print("--")
            for result in client.read_tags(names):
                print("-" if result.value is None else result.value.hex())
    finally:
        client.disconnect()


if __name__ == "__main__":
    main()
