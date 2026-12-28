-- The snapshot tables as one CapturedRDS document: a faithful copy, nulls
-- included. Columns that hold JSON text become JSON values; text that is not
-- JSON stays a string, for the schema to reject. A subquery's JSON is plain
-- text to json_object, hence json() around each.
SELECT json_object(
  'rds_db_instance', json((
    SELECT json_group_array(json_object(
             'db_instance_identifier', db_instance_identifier,
             'arn', arn,
             'account_id', account_id,
             'region', region,
             'engine', engine,
             'db_cluster_identifier', db_cluster_identifier,
             'endpoint_address', endpoint_address,
             'endpoint_port', endpoint_port,
             'publicly_accessible', publicly_accessible,
             'storage_encrypted', storage_encrypted,
             'vpc_security_groups', json(CASE WHEN json_valid(vpc_security_groups) THEN vpc_security_groups ELSE json_quote(vpc_security_groups) END))
             ORDER BY arn, db_instance_identifier)
      FROM rds_db_instance)),
  'vpc_security_group', json((
    SELECT json_group_array(json_object(
             'group_id', group_id,
             'ip_permissions', json(CASE WHEN json_valid(ip_permissions) THEN ip_permissions ELSE json_quote(ip_permissions) END))
             ORDER BY group_id)
      FROM vpc_security_group)),
  '_snapshot_meta', json((
    SELECT json_group_array(json_object(
             'captured_at', captured_at,
             'account_id', account_id,
             'plugin_version', plugin_version,
             'schema_version', schema_version))
      FROM _snapshot_meta)))
