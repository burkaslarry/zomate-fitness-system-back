"""[F008][S006] Booking notes never mutate scheduling, attendance or payment state."""
from .models import BookingRemark


def save_booking_remark(db, enrollment_id, original_date, remark, username):
    """[F008][S006] Caller holds the enrollment lock and commits note plus booking atomically."""
    row = db.get(BookingRemark, (enrollment_id, original_date))
    if row is None:
        row = BookingRemark(enrollment_id=enrollment_id, original_date=original_date)
        db.add(row)
    row.remark = remark.strip()
    row.updated_by = username
    return row
