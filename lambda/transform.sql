-- What the snapshot says about each Lambda function. One query, one row per
-- function and per alias, a function before its aliases (the first five
-- columns), or per bad value (code, message). Go adds what the policies say
-- and writes nothing if there is any bad value.

WITH
-- Everything that can have a URL and a policy. qualifier is '' for the function
-- itself. An alias whose function is not in the snapshot has no function_arn.
target AS (
  SELECT 'FUNCTION' AS kind, arn AS function_arn, '' AS qualifier, name, arn, account_id, region, url_config, policy
    FROM lambda_function
  UNION ALL
  SELECT 'ALIAS', f.arn, a.name, a.name, a.alias_arn, a.account_id, a.region, a.url_config, a.policy
    FROM lambda_alias a
    LEFT JOIN (SELECT DISTINCT name, arn, account_id, region FROM lambda_function) f
      ON f.name = a.function_name AND f.account_id = a.account_id AND f.region = a.region AND a.alias_arn = f.arn || ':' || a.name
),

-- Text that is not JSON reads as NULL, which the checks below report.
labeled AS (
  SELECT *,
         coalesce(nullif(arn, ''), nullif(name, ''), '(no ARN)') AS label,
         CASE WHEN json_valid(url_config) THEN json_extract(url_config, '$.AuthType') END AS auth_type
    FROM target
),

-- Missing and unknown values. None is guessed or read as safe.
fault(code, message) AS (
  SELECT 'E_FUNCTION_ID', label || coalesce(' ("' || name || '")', '') || ': name, account ID, region and ARN are missing or do not match'
    FROM labeled
   WHERE kind = 'FUNCTION'
     AND (name <> '' AND region <> '' AND length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'
          AND arn GLOB 'arn:aws*:lambda:' || region || ':' || account_id || ':function:' || name) IS NOT 1
  UNION ALL
  SELECT 'E_ALIAS_ID', label || coalesce(' ("' || name || '")', '') || ': name, account ID, region and ARN are missing or do not match a function in the snapshot'
    FROM labeled WHERE kind = 'ALIAS' AND (name <> '' AND function_arn <> '') IS NOT 1
  UNION ALL
  SELECT 'E_' || kind || '_TWICE', arn || ' is stored ' || count(*) || ' times'
    FROM labeled WHERE arn IS NOT NULL GROUP BY kind, arn HAVING count(*) > 1
  UNION ALL
  -- NULL is no URL. Anything else must say how it checks its callers.
  SELECT 'E_URL_AUTH_TYPE_UNKNOWN', label || ': AuthType of the function URL is ' || coalesce('"' || auth_type || '"', 'not readable')
    FROM labeled WHERE url_config IS NOT NULL AND (auth_type IN ('NONE', 'AWS_IAM')) IS NOT 1
)

SELECT function_arn, qualifier, arn, auth_type, policy, NULL AS code, NULL AS message
  FROM labeled WHERE function_arn IS NOT NULL
UNION ALL
SELECT NULL, NULL, NULL, NULL, NULL, code, message FROM fault
ORDER BY function_arn, qualifier, code, message
