# Devnet record

Devnet is a test cluster. The program here is upgradeable by a devnet key, unaudited, and verifies only the test statement (wide Fibonacci). Do not put value behind it.

## Program

| | |
|---|---|
| Program id | `TD9km3Sfat4LqAHD9CbBDQx95LCXuaoXHSiaYwQW4Ky` |
| Program data | `BDf6tH234VLAF4cPKZ4WJbEbnDMHc5xaNSz8FtHYg4aE` |
| Deployed | 7 December 2026, slot 530,348,567, signature `cBpTJMSB1SvtXnZTH3RavhPotNys1sLC11RjC63FX3s5dgdtLybtArNFStNJotvWDtzGAjxEGMaKMZsusDwmSw5` |
| Build | SBPF v3, 527,632 bytes, SHA-256 `ef85b353fd4c33af06c6f9b4c049b72cb49093737566e7a2a78281a3399957f5` |
| Checked | `solana program dump` of the deployed program gives the same hash as the build that CI run `47751639940` tested. |
| Cluster | Agave 4.5.0-rc.1 |

## First verification (7 December 2026)

The largest test proof, `tests/fixtures/wide_fib_cairo_log14.bincode` (147,516 bytes, 64 columns by 2^14 rows, Cairo's default security settings), uploaded and verified with `aten-cli` and left in place.

| | |
|---|---|
| State account | `8EWzUsdwFCSMPQvtbdkT3k4VvnpZ6zgYAnMY2ACPwwcv`, status `Accepted`, 31 of 31 steps |
| Proof buffer | `E6TNFNXwpxSqDXnxZe5Yw6LCZAPgh3pXMhhhfLRXhkAm`, sealed |
| Proof hash | `dc1a52f7db8e9038be1a1d8789f1f4c477b315e1e4d17ac19c71f8490bc01a75` |
| Statement id | `9ec6f1f499f085dfa06bce2197ff4e137d3f00bdfb2aadb1eb0c872211bc999d` |
| Config id | `da1713f7b3afe3e1de0ed48dcb45336fbf6325e410e1b81dd7b269e71591cd3a` |

Anyone can read the result without a key:

```bash
aten-cli status --url https://api.devnet.solana.com \
  --program TD9km3Sfat4LqAHD9CbBDQx95LCXuaoXHSiaYwQW4Ky \
  --state 8EWzUsdwFCSMPQvtbdkT3k4VvnpZ6zgYAnMY2ACPwwcv
```

### What it cost, from the chain

Every transaction that touched the buffer or the state account is in [`2026-12-07-log14.json`](2026-12-07-log14.json) with its signature, slot, instruction, compute units and fee. The figures below are computed from that file.

| Instruction | Transactions | Compute units, total | Largest |
|---|---:|---:|---:|
| InitBuffer | 1 | 739,915 | 739,915 |
| Write | 151 | 257,757 | 1,707 |
| Seal | 1 | 75,541 | 75,541 |
| BeginVerify | 1 | 47,434 | 47,434 |
| VerifyStep | 31 | 21,325,245 | 1,005,117 |
| All | 185 | 22,445,892 | |

- Fees: 935,000 lamports (0.000935 SOL), no priority fee. All 185 transactions succeeded.
- Rent held while the accounts stay open, returned on close: 380,384,150 lamports for the buffer and 18,982,900 for the state.
- The proof is 145 chunks. Six chunks were written twice: the first run stopped at the public RPC's rate limit, and lost confirmations were resent. A repeated write of the same bytes is accepted and changes nothing.
- Largest step: step 7 at 1,005,117 compute units of the 1,400,000 allowed, signature `fLKEkxRiD83f5pugXckiCyMxHj5HPyT1RzBajueLwwwbXW5qZhsXYrPXqp6Pg7dpxot9mPhV5wg61faqaXUM16T`. The same step measured 1,005,117 on a local validator in CI.
- Last step, which wrote `Accepted`: slot 530,353,449, signature `5yVqkQrrzvMNW9bnXDn986bscqgsrUZLXkxFR1C5eUzL1DmF5tZiLajU15g4FzsPvmBqSVawTBF7N2z6sNuskFZw`.
- Time: about 17 minutes through the public devnet RPC, nearly all of it waiting on its rate limit. The same run takes 22 seconds against a local validator.
