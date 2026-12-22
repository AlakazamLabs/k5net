# Policy vectors

Policy §8's vectors (`spec/k5net-policy-v1.md`, drafts 7 to 9), from the reference
implementation's `tools/k5p-ref/vectors/policy/`, copied byte for byte with `git show
<commit>:<path>`; the sha256 of each file is below, and matched the source's when it was
imported. Nothing here is made by this repository's code.

- **From k5p-ref `0cd73a45`** (the values made by hand, stated): `an7.json`,
  `an10.json`, `an14.json`, `an18.json`, `an26.json` and `av10.json` (AN14's and AN18's
  frames given by hand came at `1de221b6`, and are unchanged).
- **From k5p-ref `34ab955d`** (policy drafts 8 and 9): `world.json`, `an11.json`,
  `an12.json`, `an17.json`, `an20.json`, `an24.json`, `an25.json`,
  `s6-record-fields.json`, `s2-lease.json`, `s4-lifetimes.json` and
  `s6-rules-in-words.json`.
- **From k5p-ref `2dac0ea1`** (policy draft 7; unchanged at `34ab955d`): every other
  `av*.json` and `an*.json`.

What they hold:
- `world.json`: §8's fixed world: members A to E with their roles, IPv4 addresses and
  IPv6 /64s, the hub H, the `peer_id`s (one byte sixteen times: A1, B2, C3, D4, E5, 48 for
  H), and the rules R1 to R5 with their 39 bytes.
- `av1.json` to `av11.json`, `an1.json` to `an28.json`: one file per vector. Each step
  gives a packet's bytes (or, for AN12 and AN25, a list of them) and what each end
  requires of it ("at A (out)": the sender's check; "at B (in)": the receiver's): the
  verdict, how it passed or why it was dropped, the refusal record, the ICMP answer, the
  entries after, and for some the records in full. A member a step does not name did not
  happen (no record, no answer). A vector that names rules (`"rules (and no others)"`:
  AN17's R6 to R8, AN20's R9, AN24's R10 and R11) has exactly those, in place of R1 to R5.
- AN14 and AN18 state the `RELAY_OPEN` frames their words name (`"input: frames given by
  hand"`): who gave each, its body's bytes, and the fields the body was built from. The
  test gives the hub those bytes and builds no frame of its own.
- AN7, AN10, AN14, AN18, AN26 and AV10 state the values their inputs were made from
  (`"input: values made by hand"`): the payloads of the fragmented datagrams and
  segments (each fragment's bytes are a slice of one, at its offset), and H's first set
  number and path ids, which the test gives the hub's randomness in the order the file
  lists them.
- `s6-record-fields.json`: §3 and §6 of draft 9: who is "not a member", and that a record
  carries the protocol and ports only of a packet that passed §3.1.
- `s2-lease.json`: §2's table only lowers what the lease leaves (a session the lease made
  control-only stays so; a pair no rule connects has none).
- `s4-lifetimes.json`: §4.1's lifetimes, alive one second before an entry's life and gone
  at it, for each state. It names no packets: the test takes them from the files that
  make each state (AV1, AV3, AV9, AN16), so that every packet judged is still a file's.
- `s6-rules-in-words.json`: §6's rules that apply to each member, in words.
- `ref/av5.json` is the reference's AV5 from its an earlier commit (draft 6), which
  `crates/k5-control/tests/policy.rs` reads; it is byte for byte the same as `av5.json`.

Read by `crates/k5-net/tests/policy_vectors/` (one test per file, with the daemon's packet
engine) and, for `ref/av5.json`, by k5-control's tests.

## sha256

```
ff472229de35fc793df19fe4e8cd44f055386b99d4dd1a050b36bf0585909cde  world.json
7f439d715c1b9f2b7d8f9a0f37d75bc1d573c2c71304925b0b8d5703f24a298c  av1.json
d8c0de7ea08911d5618e41d6f9843d51fcc4edfc3b617a9fcda93f0bcc7f8def  av2.json
6999d8f5c95f0e10f0bced58fa13446b57ed139c838a0757a41f34c5423a05a8  av3.json
56728d398bbaf845a3bd4bc1e1c9f6bf8fd38527557fbe759cbb5c0b54120beb  av4.json
ad7c4e1ae48f5a847e5e1db67f5bdce0ade7fed5ba3e194a21b5832e69278d74  av5.json
c3ebcf9ed09b2f176498a5790b1cf85e2f40ade59e2294c86ba34c5025aee043  av6.json
6fd836959844a12fd435f9b7132420d8aab317ff41a549dae580d295b986e7b3  av7.json
472da25b2890b7f07ced0feaa4762dc86c98a1b5fb3afc9de747266f2279c4c3  av8.json
8f5c4a8e732209091fbbe2ddaa36f0befb6472be79623848f3fb024b9c43b4df  av9.json
2ef1500a2afe0832b0af1b526c83cccd6dc5f50184e01a3d11adccccec693db4  av10.json
11b72650a427edb538e0198e818eda1d7e970dee93c63aa43dd020acb08b9093  av11.json
f3d970c5312d0d05659618d066fec7fb20a19d13b0eddd4198f8559fd1d3eb96  an1.json
fb50de7e27d713d537782f63981cb7fbc866c49b12a11b84c4826c3dc3dcca6a  an2.json
399445903dad289fe971e3d8731b239f8f83c06b1cbb5a1cc738fb20fb415a20  an3.json
9ceb415410c8166c9ecb2ac36d6b6978abecab9efbd460727f7176eaf3b1e4ea  an4.json
934805bddd183a94771fed0e29ffc502b048c9de2674c28bbffe31c36d985123  an5.json
e00691061eef0e553cbc986d38b0320ad403265a8f2d0a76d5f7bd03fa551bc2  an6.json
25157c68799b1f94d8438b0944a5a7ec85ca597550fdb74a31c9556aa637dff7  an7.json
0a35f0801d90f01ba48b77fc3e1bd13c14527001b46a7ba3c7e60af932aaa76e  an8.json
1ee5fe81afc27fa51fb7912fe938516c139d56b080fd989556c723a87266386a  an9.json
21e24286e2cc8b53009cfac44e6ea15919bfd70f4edae012ffa8ea6f5e10b9a9  an10.json
d9a2e001704cd10df9caac2edb92cbd0686eb09dea4d044fdd9a6e67185fab33  an11.json
c1d69240a38e78f5ae5d4c45f6dd6f8464cb37d0a43f82be0139450cbc068f29  an12.json
579d7def0c16480e2ffbb04fa6f877e7f91fe8f145de622984bf4c215df119d8  an13.json
c0a9f22501de136983f6d18fc366bacd33aa38fef2e5f087c1bae466743cda44  an14.json
194bb076ce10e888d11da522138ac57434d37edffa889acb89a5a0ac1c52e40e  an15.json
921613c3fd5deb6b9ead03eff2e72201b271cadaf9c5aad183510fea3f40ed42  an16.json
938e63d4cec5396050a4af2db2f2d7191da01649443b99741ced4636e6071e23  an17.json
c41e8b00d7f544cc038ffc2fddb821e0e91cb187e8419d85dd7e23ddfb952efd  an18.json
95022863f67ee5d5c1c527f434d930610d80064dbfd26cad610c509e82414446  an19.json
bad3dc692cb3e1909c92a2812c130f6c857403fdf528b0130caf9ce726d435fc  an20.json
072e4d7ef414c252ade10546bb9e7d289b773559fb504ce42bce48f1eea02666  an21.json
b57b5a2b0d12b5c6df797fdc3f08a01fa5c10611047cc3dfeaac5a4f50bd1d46  an22.json
2358fe7980e86c0a8c6b26953dc10ce0750eec0d217a6faf147c99ed669452e2  an23.json
8908c0b0c84f9de154772f3288afdaa23ca277a6f2b386a0a5a7e136a6f02ee5  an24.json
bb5bd357ed3dcd11ff57a1b68043a76653a42b7b896c2d375b7c07a9685cad7a  an25.json
a1524c43a87ad8269e68da51a43dc4b60dcb16229dea649a820f7c65e8615019  an26.json
1ea0b4ce45647d776b12436f9f6636b8a2d01bccb486f1e73e714a4ec9bd6ede  an27.json
d8c7348fe02b583fb53279a2d6add619f9c4bd993a25ad36f4776841f5efaf3e  an28.json
dcebae9e4e5d8ae63e7256687efb7ae869927ec70ed5409d44e0b44075b4e96b  s6-record-fields.json
ab16c809ab7622a26796855bbd309d0c9e9581adeb34ac55c51e838474c68b79  s2-lease.json
435544a826c5e2a7e50771187de4965c6284ea751a6d9b497c46df276835d2b8  s4-lifetimes.json
3364ffe68b61931b4679bbfa0795ec320dfc331a46d319d0f0238d8c62ea1544  s6-rules-in-words.json
```
