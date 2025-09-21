"""Client side helpers for voters participating in the election."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .crypto import (
    RSAPublicKey,
    blind_token,
    random_token,
    signature_to_str,
    unblind_signature,
)
from .election import Ballot


@dataclass
class VoterSession:
    """Represents a single anonymous voting session for a voter."""

    public_key: RSAPublicKey
    token: bytes = field(default_factory=random_token)

    _blinding_factor: Optional[int] = field(init=False, default=None)
    _blinded_token: Optional[int] = field(init=False, default=None)
    _signature: Optional[int] = field(init=False, default=None)

    def blinded_token(self) -> int:
        """Return the blinded token that should be signed by the authority."""

        if self._blinded_token is None or self._blinding_factor is None:
            blinded, factor = blind_token(self.token, self.public_key)
            self._blinded_token = blinded
            self._blinding_factor = factor
        return self._blinded_token

    def receive_blinded_signature(self, blinded_signature: int) -> int:
        """Accept the blinded signature from the authority and unblind it."""

        if self._blinded_token is None or self._blinding_factor is None:
            raise RuntimeError("Token must be blinded before receiving a signature")
        signature = unblind_signature(blinded_signature, self._blinding_factor, self.public_key)
        self._signature = signature
        return signature

    def build_ballot(self, candidate: str) -> Ballot:
        """Create a ballot that can be submitted to the election tally."""

        if self._signature is None:
            raise RuntimeError("Signature not available; request one from the authority first")
        return Ballot(token=self.token.hex(), signature=signature_to_str(self._signature), candidate=candidate)

    @property
    def token_hex(self) -> str:
        return self.token.hex()

    @property
    def signature(self) -> Optional[int]:
        return self._signature
