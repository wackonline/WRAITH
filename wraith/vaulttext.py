"""Vault file name and the secrets-directory note. No cryptography."""

VAULT_FILENAME = "vault.bin"

README_TEXT = """\
This directory holds the encrypted secrets vault (vault.bin) after setup.

Do not put keys, tokens, or passwords here as ordinary files.
The vault is AES-256-GCM. The passphrase is not stored in this directory,
in config, or in the database. This build does not use the OS keyring.

Until you run `wraith secret init`, there is no vault and secret commands
store nothing.
"""
