"""Attack registry. Import order == try order in the runner."""
from __future__ import annotations

from .base import Attack, Candidate, Context
from . import (
    a_unverified,
    b_alg_none,
    c_weak_secret,
    d_jwk_injection,
    e_jku_injection,
    f_kid_traversal,
    g_algo_confusion,
    h_algo_confusion_no_key,
    extras,
)

ALL_ATTACKS: list[Attack] = [
    a_unverified.UnverifiedSignature(),
    b_alg_none.AlgNone(),
    c_weak_secret.WeakSecret(),
    f_kid_traversal.KidTraversal(),
    d_jwk_injection.JwkInjection(),
    e_jku_injection.JkuInjection(),
    g_algo_confusion.AlgoConfusion(),
    h_algo_confusion_no_key.AlgoConfusionNoKey(),
    extras.EmptySecret(),
    extras.SignatureStripping(),
]

__all__ = ["Attack", "Candidate", "Context", "ALL_ATTACKS"]
