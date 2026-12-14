// SPDX-FileCopyrightText: 2026 The Quint Specs Authors
//
// SPDX-License-Identifier: MIT

// Concrete instances of the nfssession model -- the units `quint run` and
// `quint verify` execute:
//
//   quint run    nfssession_run.qnt --main=nfssessionRef --invariant=inv
//   quint verify nfssession_run.qnt --main=nfssessionRef --invariant=inv --max-steps=15
//
// With two requests every walk reaches FREED within 15 steps, so a bound of 15
// covers every reachable state.
//
//   nfssessionRef    two requests.  Enough for one request to be admitted
//                    while the other is mid-admission when the session
//                    retires, which is the interleaving the model exists for.
//                    The corpus.
//
//   nfssessionThree  three requests.  Under `quint test` only: the model
//                    checker does not finish on it in reasonable time, and a
//                    replay harness written for two requests cannot read its
//                    traces.

module nfssessionProfiles {

    /// Two requests.
    pure val TWO_REQS: Set[int] = Set(1, 2)

    /// Three requests.
    pure val THREE_REQS: Set[int] = Set(1, 2, 3)
}

module nfssessionRef {
    import nfssessionProfiles.* from "./nfssession_run"

    import nfssession(
        REQS = TWO_REQS
    ).* from "./nfssession"
}

module nfssessionThree {
    import nfssessionProfiles.* from "./nfssession_run"

    import nfssession(
        REQS = THREE_REQS
    ).* from "./nfssession"
}
