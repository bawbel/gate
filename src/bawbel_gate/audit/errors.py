"""Why an audit record cannot be written (DESIGN.md 8.6, "Two gates on one audit file").

`AuditUnavailable` is raised before a byte of a record is written: the lock could not be taken, or
the log is not in a state the next record can follow. The reason is one of the fixed values below.
Nothing from the file, the path or the operating system's error text is kept in it (the one thing
that is, the byte offset, is a number), so a line that names it cannot carry text from the log.
"""

from __future__ import annotations

from bawbel_gate._const import AUDIT_LOCK_WAIT_SECONDS

# The lock. Rules 1 to 3 of the decision in DESIGN.md 8.6.
LOCK_NOT_FREE = "lock_not_free"
LOCK_FILE_IS_A_LINK = "lock_file_is_a_link"  # a symbolic link, or on Windows a reparse point
LOCK_FILE_NOT_A_FILE = "lock_file_not_a_file"  # a folder, a pipe, a device
LOCK_FILE_REPLACED = "lock_file_replaced"  # the open file is not the file the path names now
LOCK_FILE_CANNOT_BE_OPENED = "lock_file_cannot_be_opened"
LOCK_CALL_FAILED = "lock_call_failed"  # the system refused the lock for a reason other than "taken"

# The log. Rules 4 and 5: the last line is not a record that the next one can follow.
LOG_ENDS_IN_AN_INCOMPLETE_LINE = "log_ends_in_an_incomplete_line"
LOG_LAST_LINE_NOT_A_RECORD = "log_last_line_not_a_record"
LOG_CANNOT_BE_READ = "log_cannot_be_read"

_TEXT = {
    LOCK_NOT_FREE: f"the audit lock was not free within {AUDIT_LOCK_WAIT_SECONDS:g} seconds",
    LOCK_FILE_IS_A_LINK: "the audit lock file is a link, so it was not opened",
    LOCK_FILE_NOT_A_FILE: "the audit lock file is not a regular file",
    LOCK_FILE_REPLACED: "the audit lock file was replaced while it was opened",
    LOCK_FILE_CANNOT_BE_OPENED: "the audit lock file could not be opened",
    LOCK_CALL_FAILED: "the system refused the audit lock",
    LOG_ENDS_IN_AN_INCOMPLETE_LINE: "the audit log ends in an incomplete line",
    LOG_LAST_LINE_NOT_A_RECORD: "the last line of the audit log is not a record",
    LOG_CANNOT_BE_READ: "the audit log could not be read",
}


class AuditUnavailable(OSError):
    """The next audit record cannot be written now. `reason` is one of the values above.

    `offset` is the byte at which the last line of the log starts, for the two reasons about that
    line; a person cuts the file there. `cause` is the name of the error class that the system
    raised, where there was one, and never its text.
    """

    def __init__(self, reason: str, *, offset: int | None = None, cause: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.offset = offset
        self.cause = cause

    def describe(self) -> str:
        """One phrase for a line on stderr: what happened, and where the log needs a person."""
        text = _TEXT[self.reason]
        if self.offset is not None:
            text += f", starting at byte {self.offset}"
        if self.cause:
            text += f" ({self.cause})"
        return text


def describe_failure(exc: BaseException) -> str:
    """What a line on stderr says about an error that stopped an audit record: the phrase of an
    `AuditUnavailable`, and for any other error the name of its class and nothing else."""
    if isinstance(exc, AuditUnavailable):
        return exc.describe()
    return type(exc).__name__
