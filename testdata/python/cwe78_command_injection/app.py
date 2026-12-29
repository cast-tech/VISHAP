import os
import sys


def run_ping(host):
    os.system("ping -c 1 " + host)  # sink: unsanitized input in a shell command


if __name__ == "__main__":
    run_ping(sys.argv[1])  # source: untrusted argv
