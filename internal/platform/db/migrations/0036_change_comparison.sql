-- Predicted vs actual for each verified change (CAP-NEX-013).
ALTER TABLE change_requests ADD COLUMN comparison jsonb;
