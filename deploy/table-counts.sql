-- One line per table, `schema.table|rows`, exact. backup.sh writes it next to a dump, in
-- the snapshot the dump was taken in; restore-check.sh compares a restored copy with it.
SELECT format('%I.%I', schemaname, tablename),
       (xpath('/row/n/text()', query_to_xml(
           format('SELECT count(*) AS n FROM %I.%I', schemaname, tablename), FALSE, TRUE, '')))[1]::text
FROM pg_tables
WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
ORDER BY 1;
