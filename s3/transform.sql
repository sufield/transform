-- What the snapshot says about each S3 bucket. One query, one row per bucket
-- (the first five columns) or per bad value (code, message). Go adds what the
-- bucket policy says and writes nothing if there is any bad value.

WITH
-- Each bucket with its JSON columns read. Text that is not JSON reads as
-- NULL, which the checks below report.
bucket AS (
  SELECT *,
         coalesce(nullif(name, ''), arn, '(no bucket name)') AS label,
         CASE WHEN json_valid(acl) THEN CASE json_type(acl, '$.Grants') WHEN 'array' THEN acl -> '$.Grants' END END AS grants,
         CASE WHEN json_valid(object_ownership_controls) THEN json_extract(object_ownership_controls, '$.Rules[0].ObjectOwnership') END AS ownership
    FROM s3_bucket
),

-- Each ACL grant: who gets what.
acl_grant AS (
  SELECT b.arn, b.label, b.grants ->> (g.fullkey || '.Grantee.Type') AS kind, b.grants ->> (g.fullkey || '.Grantee.URI') AS who,
         b.grants ->> (g.fullkey || '.Permission') AS permission
    FROM bucket b, json_each(coalesce(b.grants, '[]')) g
),

-- Every setting of the bucket and of the account, one per row.
setting(place, label, name, value) AS (
  SELECT 'bucket', label, 'BlockPublicAcls', block_public_acls FROM bucket
  UNION ALL SELECT 'bucket', label, 'BlockPublicPolicy', block_public_policy FROM bucket
  UNION ALL SELECT 'bucket', label, 'IgnorePublicAcls', ignore_public_acls FROM bucket
  UNION ALL SELECT 'bucket', label, 'RestrictPublicBuckets', restrict_public_buckets FROM bucket
  UNION ALL SELECT 'account', 'account settings', 'BlockPublicAcls', block_public_acls FROM s3_account_settings
  UNION ALL SELECT 'account', 'account settings', 'BlockPublicPolicy', block_public_policy FROM s3_account_settings
  UNION ALL SELECT 'account', 'account settings', 'IgnorePublicAcls', ignore_public_acls FROM s3_account_settings
  UNION ALL SELECT 'account', 'account settings', 'RestrictPublicBuckets', restrict_public_buckets FROM s3_account_settings
),

-- Missing and unknown values. None is guessed or read as safe.
fault(code, message) AS (
  SELECT 'E_BUCKET_ID', label || ': name, account ID, region and ARN are missing or do not match'
    FROM bucket
   WHERE (name <> '' AND region <> '' AND length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'
          AND arn GLOB 'arn:aws*:s3:::?*' AND substr(arn, instr(arn, ':s3:::') + 6) = name) IS NOT 1
  UNION ALL
  SELECT 'E_BUCKET_TWICE', arn || ' is stored ' || count(*) || ' times'
    FROM bucket WHERE arn IS NOT NULL GROUP BY arn HAVING count(*) > 1
  UNION ALL
  -- All four, also the two that close nothing: a hole in the answer of S3 is not trusted.
  SELECT CASE place WHEN 'bucket' THEN 'E_PUBLIC_ACCESS_BLOCK_UNKNOWN' ELSE 'E_ACCOUNT_SETTINGS_UNKNOWN' END,
         label || ': ' || name || ' is ' || coalesce('"' || value || '"', 'missing')
    FROM setting WHERE (typeof(value) = 'integer' AND value IN (0, 1)) IS NOT 1
  UNION ALL
  SELECT 'E_ACCOUNT_SETTINGS_UNKNOWN', 'account settings: stored ' || count(*) || ' times' FROM s3_account_settings HAVING count(*) > 1
  UNION ALL
  SELECT 'E_ACCOUNT_SETTINGS_UNKNOWN', 'account settings: they are of account ' || coalesce('"' || a.account_id || '"', '(missing)') || ', not of the snapshot''s'
    FROM s3_account_settings a, _snapshot_meta m WHERE a.account_id IS NOT m.account_id
  UNION ALL
  -- NULL is a bucket without ownership controls, where ACLs count.
  SELECT 'E_OBJECT_OWNERSHIP_UNKNOWN', label || ': object ownership is ' || coalesce('"' || ownership || '"', 'not readable')
    FROM bucket
   WHERE object_ownership_controls IS NOT NULL
     AND (ownership IN ('BucketOwnerEnforced', 'BucketOwnerPreferred', 'ObjectWriter')) IS NOT 1
  UNION ALL
  SELECT 'E_ACL_UNKNOWN', label || ': the ACL is not an object with a list of Grants' FROM bucket WHERE grants IS NULL
  UNION ALL
  SELECT 'E_ACL_UNKNOWN', label || ': the ACL grants ' || coalesce('"' || permission || '"', 'nothing readable') || ' to ' || coalesce('"' || coalesce(who, kind) || '"', 'nobody readable')
    FROM acl_grant
   WHERE (permission IN ('READ', 'WRITE', 'READ_ACP', 'WRITE_ACP', 'FULL_CONTROL')
          AND CASE kind
                WHEN 'CanonicalUser' THEN 1
                WHEN 'AmazonCustomerByEmail' THEN 1
                WHEN 'Group' THEN who IN ('http://acs.amazonaws.com/groups/global/AllUsers', 'http://acs.amazonaws.com/groups/global/AuthenticatedUsers', 'http://acs.amazonaws.com/groups/s3/LogDelivery')
              END) IS NOT 1
),

-- S3 applies a setting if it is on for the bucket or for the account. Without
-- the account's row the bucket alone decides. The two Block settings are not
-- here: they refuse new public grants and leave those that exist.
applied AS (
  SELECT b.arn, b.name, b.policy,
         b.restrict_public_buckets OR coalesce(a.restrict_public_buckets, 0) AS restricted,
         -- BucketOwnerEnforced turns ACLs off, for the bucket and its objects.
         NOT (b.ignore_public_acls OR coalesce(a.ignore_public_acls, 0)) AND b.ownership IS NOT 'BucketOwnerEnforced' AS acls_count
    FROM bucket b LEFT JOIN s3_account_settings a
)

SELECT arn, policy, restricted,
       acls_count,
       -- READ on a bucket is the list of its objects, never their content.
       acls_count AND EXISTS (SELECT 1 FROM acl_grant g WHERE g.arn = applied.arn AND g.who = 'http://acs.amazonaws.com/groups/global/AllUsers'
                                 AND g.permission IN ('READ', 'FULL_CONTROL')) AS acl_lists,
       NULL AS code,
       NULL AS message
  FROM applied
UNION ALL
SELECT NULL, NULL, NULL, NULL, NULL, code, message FROM fault
ORDER BY arn, code, message
