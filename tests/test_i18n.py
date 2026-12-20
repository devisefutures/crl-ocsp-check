# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Devise Futures, Lda.
# Author: José Miranda
from crl_ocsp_check import i18n


def test_number_format_en_and_pt():
    try:
        i18n.set_lang("en")
        assert i18n.nf(1234567.891, 1) == "1,234,567.9"
        i18n.set_lang("pt")
        assert i18n.nf(1234567.891, 1) == "1\u00a0234\u00a0567,9"
        assert i18n.loc("12.5") == "12,5"
    finally:
        i18n.set_lang("en")


def test_pt_catalogues_have_no_unformattable_keys():
    from crl_ocsp_check import pt_cli, pt_report
    import string
    for k, v in {**pt_cli.PT, **pt_report.PT}.items():
        keys = {f[1] for f in string.Formatter().parse(k) if f[1]}
        vals = {f[1] for f in string.Formatter().parse(v) if f[1]}
        assert keys == vals, (k, v)
