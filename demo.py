"""Demonstration script for the anonymous end-to-end voting system."""
from __future__ import annotations

from anonymous_voting.election import Ballot, Election
from anonymous_voting.voter import VoterSession


def main() -> None:
    candidates = ["Alice", "Bob", "Charlie"]
    election = Election(candidates)

    # Simulate three voters going through the protocol end-to-end.
    voter_choices = ["Alice", "Charlie", "Alice"]
    sessions = [VoterSession(election.authority.public_key) for _ in voter_choices]

    print("=== Anonymous voting demo ===")
    for idx, (session, choice) in enumerate(zip(sessions, voter_choices), start=1):
        blinded = session.blinded_token()
        print(f"Voter {idx}: generated blinded token {blinded}")

        signed = election.authority.sign_blinded_token(blinded)
        print(f"Voter {idx}: authority returned blinded signature {signed}")

        session.receive_blinded_signature(signed)
        ballot = session.build_ballot(choice)
        print(
            f"Voter {idx}: casting ballot for {choice} with token {ballot.token[:16]}… and signature {ballot.signature[:32]}…"
        )
        election.submit_ballot(ballot)

    print("\nFinal tally:")
    for candidate, votes in election.tally().items():
        print(f"  {candidate}: {votes}")


if __name__ == "__main__":
    main()
