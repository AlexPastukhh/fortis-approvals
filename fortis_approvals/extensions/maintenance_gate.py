"""Compatibility import of the shared protected maintenance gate."""
from .maintenance_interlock_reader import (
    Coordinate, Reservation, MaintenanceGate, bind_record, bind_startup_handoff,
    validate_transition, paired_subjects, paired_operation_id, matching_holds,
    latest_startup, hold_snapshot, maintenance_coordinate,
)
