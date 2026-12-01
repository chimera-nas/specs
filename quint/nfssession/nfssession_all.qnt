// SPDX-FileCopyrightText: 2026 The Quint Specs Authors
// SPDX-License-Identifier: MIT
//
// Umbrella entry point for the nfssession family: it names one module from the
// run file and one from the test file, so that a single load brings in both.
// See nfsdrc/nfsdrc_all.qnt for why this shape exists.
//
// This module is never simulated or tested itself; --main always selects a
// module from one of the imported files.  Nothing may be added here.
module nfssessionAll {
    import nfssessionRef.* from "./nfssession_run"
    import nfssessionTestRef.* from "./nfssessionTest"
}
