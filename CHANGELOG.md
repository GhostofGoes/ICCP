## [0.1.0-alpha.1](https://github.com/GhostofGoes/ICCP/releases/tag/v0.1.0-alpha.1) - 2026-12-24

### Features

- **dissect:** decode each MMS PDU and name its service in the decode command ([3c1fbcdd](https://github.com/GhostofGoes/ICCP/commit/3c1fbcddd41776dd224e8fcad67dc9c5df417ad7))
- **mms:** decode and encode the name, attribute, list, and event services ([367801d8](https://github.com/GhostofGoes/ICCP/commit/367801d8d0513d454c6465120a5b88217f44f5ba))
- **mms:** decode and encode read, write, and information report ([608f1c49](https://github.com/GhostofGoes/ICCP/commit/608f1c4974e90ebe2fa47beee274d3e0003aeedb))
- **mms:** decode and encode the MMS PDUs ([8e377110](https://github.com/GhostofGoes/ICCP/commit/8e3771109100af5c54c1d71bf3cfc83017be9cef))
- **mms:** decode and encode service errors, rejects, and initiate PDUs ([39a63b59](https://github.com/GhostofGoes/ICCP/commit/39a63b59206d6b6bd49c868e87f6d16d1e5f2ac6))
- **mms:** decode and encode type specifications and variable access ([a4a91d5d](https://github.com/GhostofGoes/ICCP/commit/a4a91d5d069065354b7f877fc8d50ada59786fb4))
- **mms:** decode and encode names and data values ([f3d87bc4](https://github.com/GhostofGoes/ICCP/commit/f3d87bc438973adf0b3e5ca4b2548533967a9330))
- **cli:** report a cut capture, missing octets, and other link types ([f6d10581](https://github.com/GhostofGoes/ICCP/commit/f6d10581d003e974bf22c4d4a538faa9c56711f8))
- **session:** accept a CONNECT with one empty user data parameter ([b8ba9cd7](https://github.com/GhostofGoes/ICCP/commit/b8ba9cd7a032e6666d0936e080bd2c12b25db83d))
- add a constant function for the default limits ([4232ebec](https://github.com/GhostofGoes/ICCP/commit/4232ebec7426a7e783c00084e8cefb12e3401d9c))
- **cotp:** report a parameter that class 0 does not use ([0af6f120](https://github.com/GhostofGoes/ICCP/commit/0af6f120b82854a9aa6023f7ee4bee7d2d8ffbc6))
- **ber:** reject the universal tag 0 in the writer ([9ac9e9e0](https://github.com/GhostofGoes/ICCP/commit/9ac9e9e064d79d5db56e22f2a39b56a7c8dc3409))
- **acse:** decode and encode ACSE APDUs ([3f453092](https://github.com/GhostofGoes/ICCP/commit/3f45309250df1362269d518a7bb45f682c1ee75b))
- **dissect:** join the lower layers for one connection ([9743f8aa](https://github.com/GhostofGoes/ICCP/commit/9743f8aa172dcd10341713d2f99609023540b65f))
- **cli:** read captures and replay the reference capture ([4b2c3306](https://github.com/GhostofGoes/ICCP/commit/4b2c3306b405970f409a382edc6b8329ef5b4dd7))
- **presentation:** decode and encode presentation PPDUs ([ff420ccd](https://github.com/GhostofGoes/ICCP/commit/ff420ccdd75aaffb2834c057c71f5a506f9a65ac))
- **cli:** add the decode command ([e7e4dd0c](https://github.com/GhostofGoes/ICCP/commit/e7e4dd0c0e19aa7dc5cdaacfeef1fad9c5a514c0))
- **cotp:** decode and encode class 0 TPDUs ([b9fec748](https://github.com/GhostofGoes/ICCP/commit/b9fec7481cbb09b876e8c3c759fc41eb2098c040))
- **ber:** add a writer that fills a buffer from its end ([aabdcb8c](https://github.com/GhostofGoes/ICCP/commit/aabdcb8cab8ade52ef8f5228efb7e56a61770e6d))
- **ber:** decode integers, object identifiers, and strings ([c9148792](https://github.com/GhostofGoes/ICCP/commit/c91487927f9d611c49497b31f9af2f2e038010e2))
- **session:** decode and encode session SPDUs ([cc2dbefb](https://github.com/GhostofGoes/ICCP/commit/cc2dbefb14623051a997587857635b4d1eef1876))
- **cotp:** reassemble segmented data with size and fragment limits ([5e1273dc](https://github.com/GhostofGoes/ICCP/commit/5e1273dc9af4944384c85452be5c919c007aeb0c))
- **tpkt:** decode and encode TPKT frames ([c9610815](https://github.com/GhostofGoes/ICCP/commit/c961081561ae447bbec3a05d3a3c204c2f1d24d6))
- **ber:** add a borrowed reader with depth and element limits ([52f0d7b1](https://github.com/GhostofGoes/ICCP/commit/52f0d7b137e78d371935fe64c10111948b450897))
- **ber:** decode tags and lengths ([28a114da](https://github.com/GhostofGoes/ICCP/commit/28a114daf5e47f353d870e02bb3ce9d3b261e0ff))
- add the tase2 crate with limits, errors, and decoder modes ([5849eac1](https://github.com/GhostofGoes/ICCP/commit/5849eac1c141e6def608953c2ae25b308c833896))

### Performance

- **ber:** inline four functions of the reader ([bf593d99](https://github.com/GhostofGoes/ICCP/commit/bf593d99864a0ef06d8879d8ebebec38ee2d3b4c))
- **mms:** decode one level of each item in the visit of a view ([570db822](https://github.com/GhostofGoes/ICCP/commit/570db822b29aad5f0067514dfacad405351fb440))
