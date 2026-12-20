"""
CryptBox — a practical encryption / decryption tool.

Public surface:

    from cryptbox import core        # the cryptography engine
    from cryptbox import keyfile     # saving and loading key files
    from cryptbox import passwords   # strength meter and generators
    from cryptbox import shred       # hashing and secure deletion

Run the GUI with ``python -m cryptbox``, or the CLI with
``python -m cryptbox.cli --help``.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
