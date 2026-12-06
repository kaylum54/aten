# Security

Aten is unaudited and under active development. Do not use it to protect anything of value.

## Reporting a problem

If you find a way to make the verifier accept a proof it should reject, or any other security problem, please report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue for a soundness bug.

If the problem is in upstream S-two code, report it to StarkWare as their security policy asks (`security@starkware.co`), and tell us too if you can.

## What counts

- A proof accepted for a false statement, or under weaker parameters than the program pins.
- A verdict that can be attached to a different statement or proof than the one verified.
- A way to corrupt or skip steps of a verification split across transactions.
- Loss or lock of an uploader's rent.
