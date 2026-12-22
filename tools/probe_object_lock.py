"""Is there a working object-lock (WORM) store to mirror the audit log into?

Milestone 5 requirement 8 says: attempt the S3/object-lock mirror ONLY if a
working object-lock image can be pulled, and do not substitute a mock and call
it WORM. This script is how that question gets answered, so the answer is
reproducible rather than asserted.

It does not ask whether the API exists. Every S3 implementation worth the name
accepts ``put_object`` with ``ObjectLockMode=COMPLIANCE`` and returns the
configuration back. The only thing that matters is whether a DELETE is
*refused*, so that is what this probes:

    1. create a bucket with object lock enabled
    2. put an object under a COMPLIANCE retention a day out
    3. try to delete it     - a real WORM store refuses
    4. try to overwrite it  - a real WORM store refuses

A store that passes (3) and (4) can hold a checkpoint that nobody, including
the account that wrote it, can remove before the retention expires. A store
that fails them is ordinary object storage with extra metadata, and storing a
checkpoint there would be security theatre: it would read as a WORM control in
an architecture diagram and stop nothing.

    python tools/probe_object_lock.py --endpoint http://localhost:4566

Exit 0 means a usable WORM store. Exit 1 means one is not available, which is
a recorded result and not a failure of this script.
"""

from __future__ import annotations

import argparse
import datetime
import sys

RESULT_ENFORCED = 0
RESULT_NOT_ENFORCED = 1
RESULT_UNREACHABLE = 2


def probe(endpoint: str, bucket: str, key_id: str, secret: str, region: str) -> int:
    try:
        import boto3
        import botocore.exceptions
    except ImportError:
        print("boto3 is not installed; pip install boto3", file=sys.stderr)
        return RESULT_UNREACHABLE

    s3 = boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=key_id,
        aws_secret_access_key=secret,
        region_name=region,
    )

    print(f"probing {endpoint}")
    try:
        s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
    except botocore.exceptions.ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code not in {"BucketAlreadyOwnedByYou", "BucketAlreadyExists"}:
            print(f"  cannot create an object-lock bucket: {code}")
            return RESULT_NOT_ENFORCED
    except Exception as exc:  # noqa: BLE001 - connection errors vary
        print(f"  unreachable: {type(exc).__name__}: {exc}")
        return RESULT_UNREACHABLE

    try:
        config = s3.get_object_lock_configuration(Bucket=bucket)
        print(f"  object lock reported: {config['ObjectLockConfiguration']}")
    except botocore.exceptions.ClientError as exc:
        print(f"  no object-lock configuration: {exc.response['Error']['Code']}")
        return RESULT_NOT_ENFORCED

    until = datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=1)
    s3.put_object(
        Bucket=bucket,
        Key="probe.json",
        Body=b'{"probe": true}',
        ObjectLockMode="COMPLIANCE",
        ObjectLockRetainUntilDate=until,
    )
    head = s3.head_object(Bucket=bucket, Key="probe.json")
    mode = head.get("ObjectLockMode")
    retain = head.get("ObjectLockRetainUntilDate")
    print(f"  stored under {mode} until {retain}")

    delete_refused = False
    try:
        s3.delete_object(Bucket=bucket, Key="probe.json")
    except botocore.exceptions.ClientError as exc:
        delete_refused = True
        print(f"  DELETE refused: {exc.response['Error']['Code']}")
    else:
        try:
            s3.head_object(Bucket=bucket, Key="probe.json")
            print("  DELETE accepted but the object survived (a delete marker)")
            delete_refused = True
        except botocore.exceptions.ClientError:
            print("  DELETE accepted and the object is GONE")

    overwrite_refused = False
    if delete_refused:
        try:
            s3.put_object(Bucket=bucket, Key="probe.json", Body=b'{"probe": "tampered"}')
        except botocore.exceptions.ClientError as exc:
            overwrite_refused = True
            print(f"  OVERWRITE refused: {exc.response['Error']['Code']}")
        else:
            body = s3.get_object(Bucket=bucket, Key="probe.json")["Body"].read()
            if b"tampered" in body:
                print("  OVERWRITE accepted and the content changed")
            else:
                overwrite_refused = True
                print("  OVERWRITE accepted but the retained version is unchanged")

    print()
    if delete_refused and overwrite_refused:
        print("VERDICT: object lock IS enforced. A WORM mirror is possible here.")
        return RESULT_ENFORCED
    print(
        "VERDICT: object lock is NOT enforced. This store accepts the API and "
        "ignores it.\n"
        "         Do not mirror the audit log here and call it WORM. Use the "
        "checkpoint\n"
        "         export (python -m triage.audit checkpoint --out FILE) as the "
        "lighter control."
    )
    return RESULT_NOT_ENFORCED


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    parser.add_argument("--endpoint", default="http://localhost:9000")
    parser.add_argument("--bucket", default="triage-audit-worm-probe")
    parser.add_argument("--access-key", default="minioadmin")
    parser.add_argument("--secret-key", default="minioadmin")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args(argv)
    return probe(args.endpoint, args.bucket, args.access_key, args.secret_key, args.region)


if __name__ == "__main__":
    raise SystemExit(main())
