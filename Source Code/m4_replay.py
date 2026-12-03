"""M4: per-direction replay protection."""

from typing import Dict

from interfaces import A_TO_B, B_TO_A


class ReplayProtection:
    def __init__(self) -> None:
        self._last_accepted: Dict[str, int] = {
            A_TO_B: 0,
            B_TO_A: 0,
        }

    def validate_counter(self, direction: str, msg_num: int) -> bool:
        if direction not in self._last_accepted:
            raise ValueError("direction must be A_TO_B or B_TO_A")
        if not isinstance(msg_num, int) or isinstance(msg_num, bool):
            raise TypeError("msg_num must be an integer")
        if msg_num <= 0 or msg_num >= 2**64:
            raise ValueError("msg_num is outside the valid counter range")
        return msg_num > self._last_accepted[direction]

    def commit_counter(self, direction: str, msg_num: int) -> None:
        if not self.validate_counter(direction, msg_num):
            raise ValueError("counter is not higher than the accepted counter")
        self._last_accepted[direction] = msg_num

    def get_last_accepted(self, direction: str) -> int:
        if direction not in self._last_accepted:
            raise ValueError("direction must be A_TO_B or B_TO_A")
        return self._last_accepted[direction]

    def snapshot(self) -> Dict[str, int]:
        return dict(self._last_accepted)


def decrypt_and_commit(
    replay: ReplayProtection,
    decrypt_function,
    key: bytes,
    direction: str,
    header_aad: bytes,
    msg_num: int,
    ciphertext: bytes,
):
    """Validate before decryption, then commit only after authenticated success."""
    if not replay.validate_counter(direction, msg_num):
        raise ValueError("repeated or lower replay counter")
    plaintext = decrypt_function(key, direction, header_aad, msg_num, ciphertext)
    replay.commit_counter(direction, msg_num)
    return plaintext
