-- Every way an Ec2Snapshot (bound as JSON) breaks "each instance that is not
-- gone, exactly once". Written apart from transform.sql, so that an instance
-- lost there is found here.
WITH want(arn) AS (
       SELECT DISTINCT arn FROM ec2_instance
        WHERE state IS NULL OR (state <> 'terminated' AND state <> 'shutting-down')),
     got(arn) AS (
       SELECT coalesce(json_extract(value, '$.id'), '(no id)') FROM json_each(?, '$.assets')),
     counted AS (
       SELECT arn, (SELECT count(*) FROM got WHERE got.arn = want.arn) AS n FROM want)
SELECT coalesce(arn, '(no ARN)') || ' appears ' || n || ' times, want exactly once' FROM counted WHERE n <> 1
UNION ALL
SELECT DISTINCT arn || ' is not a captured instance that still exists' FROM got
 WHERE NOT EXISTS (SELECT 1 FROM want WHERE want.arn = got.arn)
