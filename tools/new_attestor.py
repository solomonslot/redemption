#!/usr/bin/env python3
"""
Helper script to generate a new random attestor EVM keypair.

Usage:
  python tools/new_attestor.py

Output:
  ATTESTOR_ADDRESS = 0x...
  ATTESTOR_EVM_PRIVKEY = 0x...

Security:
- Keep the private key secret. This key never needs ETH; it only signs data.
"""

from eth_account import Account


def main() -> None:
    acct = Account.create()  # Uses secure randomness from OS
    print("ATTESTOR_ADDRESS =", acct.address)
    print("ATTESTOR_EVM_PRIVKEY =", acct.key.hex())


if __name__ == "__main__":
    main()
