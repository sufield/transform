-- Every way a LambdaSnapshot (bound as JSON) breaks "each function, exactly once".
-- Written apart from transform.sql, so that a function lost there is found here.
WITH want(arn) AS (SELECT DISTINCT arn FROM lambda_function),
     got(arn) AS (
       SELECT coalesce(json_extract(value, '$.id'), '(no id)') FROM json_each(?, '$.assets')),
     counted AS (
       SELECT arn, (SELECT count(*) FROM got WHERE got.arn = want.arn) AS n FROM want)
SELECT coalesce(arn, '(no ARN)') || ' appears ' || n || ' times, want exactly once' FROM counted WHERE n <> 1
UNION ALL
SELECT DISTINCT arn || ' is not a captured function' FROM got
 WHERE NOT EXISTS (SELECT 1 FROM want WHERE want.arn = got.arn)
