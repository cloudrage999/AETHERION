-- Change Intelligence report (CAP-NEX-005..009), computed when a change is planned.
ALTER TABLE change_requests ADD COLUMN intelligence jsonb;
