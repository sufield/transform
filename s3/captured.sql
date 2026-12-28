-- The snapshot tables as one CapturedS3 document: a faithful copy, nulls
-- included. Columns that hold JSON text become JSON values; text that is not
-- JSON stays a string, for the schema to reject. A subquery's JSON is plain
-- text to json_object, hence json() around each.
SELECT json_object(
  's3_bucket', json((
    SELECT json_group_array(json_object(
             'name', name,
             'arn', arn,
             'account_id', account_id,
             'region', region,
             'block_public_acls', block_public_acls,
             'block_public_policy', block_public_policy,
             'ignore_public_acls', ignore_public_acls,
             'restrict_public_buckets', restrict_public_buckets,
             'object_ownership_controls', json(CASE WHEN json_valid(object_ownership_controls) THEN object_ownership_controls ELSE json_quote(object_ownership_controls) END),
             'acl', json(CASE WHEN json_valid(acl) THEN acl ELSE json_quote(acl) END),
             'policy', json(CASE WHEN json_valid(policy) THEN policy ELSE json_quote(policy) END))
             ORDER BY arn, name)
      FROM s3_bucket)),
  's3_account_settings', json((
    SELECT json_group_array(json_object(
             'account_id', account_id,
             'block_public_acls', block_public_acls,
             'block_public_policy', block_public_policy,
             'ignore_public_acls', ignore_public_acls,
             'restrict_public_buckets', restrict_public_buckets)
             ORDER BY account_id)
      FROM s3_account_settings)),
  '_snapshot_meta', json((
    SELECT json_group_array(json_object(
             'captured_at', captured_at,
             'account_id', account_id,
             'plugin_version', plugin_version,
             'schema_version', schema_version))
      FROM _snapshot_meta)))
