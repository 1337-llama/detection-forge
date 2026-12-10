"""ES|QL backend with Sigma case semantics on the project index template (ADR-0006).

The index template (`pipelines/es_index_template.json`) maps every string as a
`keyword` with a `lowercase` normalizer and a `cased` sub-field that keeps the
original value. On that mapping:

- plain (case-insensitive) string values are written lowercased, because
  `like`, `starts_with` and `ends_with` compare against the normalized values;
- `cased` values and `re` patterns are compared against `<field>.cased`, so they
  keep their case-sensitive meaning;
- `re|i` can't be expressed (ES|QL regex has no inline `(?i)`), so it is a
  conversion error;
- `not X` becomes `not coalesce(X, false)`, so a negated condition on a missing
  field matches, as in Sigma (and the fast tier's `NOT COALESCE(..., 0)`).
"""

from __future__ import annotations

import dataclasses

from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.exceptions import SigmaFeatureNotSupportedByBackendError
from sigma.types import SigmaCasedString, SigmaRegularExpressionFlag, SigmaString

CASED_SUFFIX = ".cased"
ADR = "ADR-0006"


def _cased_field(cond):
    return dataclasses.replace(cond, field=cond.field + CASED_SUFFIX)


class ForgeESQLBackend(ESQLBackend):
    name = "Detection Forge ES|QL (case-insensitive, ADR-0006)"

    # A grouped `field in (...)` would bypass the per-value handling below.
    convert_or_as_in = False

    def convert_condition_field_eq_val_str_case_sensitive(self, cond, state):
        # Same operators as the case-insensitive path, on the case-preserving
        # sub-field; the value keeps its case (see convert_value_str).
        return self.convert_condition_field_eq_val_str(_cased_field(cond), state)

    def convert_value_str(self, s: SigmaString, state) -> str:
        out = super().convert_value_str(s, state)
        return out if isinstance(s, SigmaCasedString) else out.lower()

    def convert_value_like(self, value: SigmaString) -> str:
        out = super().convert_value_like(value)
        return out if isinstance(value, SigmaCasedString) else out.lower()

    def convert_condition_not(self, cond, state):
        # Sigma: a condition on a missing field is false, so its negation is true.
        # ES|QL `not null` is null (row dropped), so wrap the operand in coalesce.
        out = super().convert_condition_not(cond, state)
        if isinstance(out, str) and out.startswith("not "):
            return f"not coalesce({out[4:]}, false)"
        return out

    def convert_condition_field_eq_val_re(self, cond, state):
        if SigmaRegularExpressionFlag.IGNORECASE in (cond.value.flags or set()):
            raise SigmaFeatureNotSupportedByBackendError(
                f"re|i is not supported in the backend tier: ES|QL regular expressions have no "
                f"case-insensitive flag ({ADR}).", source=cond.source)
        return super().convert_condition_field_eq_val_re(_cased_field(cond), state)
