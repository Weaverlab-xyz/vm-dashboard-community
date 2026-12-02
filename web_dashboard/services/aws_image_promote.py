"""AWS side of cross-cloud image promotion: export an AMI to a VHD, import a VHD from S3 as an AMI
(copy and rename), and the ECS task that runs the promote runner.

Moved out of aws_service.py, which re-exports every name here, so `aws_service.NAME` (what
packer_build_service, image_registry_service and promote_runner_service call) resolves as before.
The AMI re-registration helpers the import path uses (`_ami_bdms_for_register`,
`_ami_register_kwargs`, `_deregister_ami_sync`) stay in aws_service.py, because the AMI operations
there use them too, and are reached like every other shared name.

How this file reaches the rest of aws_service, and why it matters. Everything it needs from there
(the client helpers, AWSError, the botocore exception classes, the AMI helpers above) is looked up
as `_az.NAME` AT CALL TIME, never bound with `from .aws_service import NAME`. Tests patch those
helpers on aws_service; a name bound at import time here would keep pointing at the real one and
the patch would silently stop reaching this code. `_az` is bound at the bottom of the file so that
either module can be imported first."""


# ── Export AMI to VHD (portable artefact for cross-cloud promotion) ───────────

def _export_image_to_vhd_sync(
    region: str,
    ami_id: str,
    s3_bucket: str,
    s3_prefix: str,
    role_name: str,
    description: str,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> dict:
    """Trigger ec2:ExportImage for an AMI and poll until completion.

    Requires the `vmimport` IAM service role (or one named via role_name) with
    trust policy permitting vmie.amazonaws.com — see
    https://docs.aws.amazon.com/vm-import/latest/userguide/required-permissions.html

    Returns {task_id, s3_url, format}.
    """
    import time
    ec2 = _az._get_ec2(region)

    prefix = s3_prefix.rstrip("/") + "/" if s3_prefix and not s3_prefix.endswith("/") else (s3_prefix or "")
    if progress_cb:
        progress_cb(f"Starting AWS export-image for {ami_id} → s3://{s3_bucket}/{prefix}")

    resp = ec2.export_image(
        ImageId=ami_id,
        DiskImageFormat="VHD",
        S3ExportLocation={"S3Bucket": s3_bucket, "S3Prefix": prefix},
        RoleName=role_name,
        Description=description or f"Exported by vm-cli-dashboard from {ami_id}",
    )
    task_id = resp["ExportImageTaskId"]
    if progress_cb:
        progress_cb(f"Export task created: {task_id}")

    started = time.time()
    last_progress = ""
    while True:
        tasks = ec2.describe_export_image_tasks(ExportImageTaskIds=[task_id]).get("ExportImageTasks", [])
        if not tasks:
            raise _az.AWSError(f"Export task {task_id} disappeared")
        task = tasks[0]
        status = (task.get("Status") or "").lower()
        msg = task.get("StatusMessage") or task.get("Progress") or ""
        if msg and msg != last_progress and progress_cb:
            progress_cb(f"Export {task_id}: {status} ({msg})")
            last_progress = msg

        if status == "completed":
            s3_url = f"s3://{s3_bucket}/{prefix}{task_id}.vhd"
            if progress_cb:
                progress_cb(f"Export complete: {s3_url}")
            return {"task_id": task_id, "s3_url": s3_url, "format": "vhd"}
        if status in ("cancelled", "deleted"):
            raise _az.AWSError(f"Export task {task_id} ended in state '{status}': {msg}")
        if status == "failed":
            raise _az.AWSError(f"Export task {task_id} failed: {msg}")

        if time.time() - started > timeout:
            raise _az.AWSError(f"Export task {task_id} timed out after {timeout}s (last status: {status})")

        time.sleep(poll_interval)


async def export_image_to_vhd(
    region: str,
    ami_id: str,
    s3_bucket: str,
    s3_prefix: str = "exports/",
    role_name: str = "vmimport",
    description: str = "",
    poll_interval: int = 30,
    timeout: int = 7200,
    progress_cb=None,
) -> dict:
    """Export an AMI to a VHD in S3. Returns {task_id, s3_url, format}.

    progress_cb is an optional sync callable taking a single string for
    streaming status into a Job log.
    """
    try:
        return await _az._to_thread(
            _export_image_to_vhd_sync,
            region, ami_id, s3_bucket, s3_prefix, role_name,
            description, poll_interval, timeout, progress_cb,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to export {ami_id} to VHD: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── Import VHD from S3 (cross-cloud promote target side) ─────────────────────

def _copy_and_rename_ami_sync(
    ec2,
    region: str,
    source_ami_id: str,
    name: str,
    description: str,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> str:
    """Re-register `source_ami_id` as a new AMI named `name`, wait for it to become
    available, then deregister the source AMI. Returns the new AMI id.

    ec2:ImportImage can't name the AMI it creates — it auto-generates
    ``import-ami-…`` — and an AMI's Name is immutable. To give a promoted AMI
    the same ``{name}-{version}`` identity the Azure/GCP promotes produce, the
    freshly-imported AMI is re-registered under the desired Name and the temporary
    one dropped.

    register_image, NOT copy_image, for two reasons:

      * ImportImage emits ``DeleteOnTermination: false`` on the root device, and
        neither import_image nor copy_image accepts a block-device override — this
        re-register is the only point in the whole promote where that flag can be
        corrected. Left alone it strands an untagged root volume on every terminate
        of a promoted image, which is where this account's orphaned volumes came
        from.
      * copy_image duplicates the snapshot; register_image reuses the imported one,
        so the rename is near-instant instead of a second full snapshot copy, and
        stops paying to store the same bits twice.

    The trade is that register_image sets only what it is given, so
    ``_ami_register_kwargs`` has to carry the boot/capability attributes forward
    explicitly. The new AMI SHARES the source's snapshot — hence the source is
    deregistered with that snapshot held back rather than deleted.
    """
    import time
    if progress_cb:
        progress_cb(f"Renaming imported AMI {source_ami_id} -> '{name}' via register_image")

    imgs = ec2.describe_images(ImageIds=[source_ami_id], Owners=["self"]).get("Images", [])
    if not imgs:
        raise _az.AWSError(f"Imported AMI {source_ami_id} not found or not owned by this account.")
    src = imgs[0]

    bdms = _az._ami_bdms_for_register(src, pin_delete_on_termination=True)
    shared_snapshot_ids = [m["Ebs"]["SnapshotId"] for m in bdms
                           if "Ebs" in m and "SnapshotId" in m["Ebs"]]
    new_ami_id = ec2.register_image(**_az._ami_register_kwargs(
        src, name=name,
        description=description or f"Promoted AMI (renamed from {source_ami_id})",
        bdms=bdms,
    ))["ImageId"]
    ec2.create_tags(
        Resources=[new_ami_id],
        Tags=[
            {"Key": "managed-by", "Value": "vm-dashboard"},
            {"Key": "PromotedFrom", "Value": source_ami_id},
            {"Key": "Name", "Value": name},
        ],
    )
    if progress_cb:
        progress_cb(f"Registered {new_ami_id}; waiting for it to become available")

    started = time.time()
    while True:
        imgs = ec2.describe_images(ImageIds=[new_ami_id], Owners=["self"]).get("Images", [])
        state = (imgs[0].get("State") if imgs else "") or ""
        if state == "available":
            break
        if state in ("failed", "error", "invalid", "deregistered"):
            reason = (imgs[0].get("StateReason", {}) or {}).get("Message", "") if imgs else ""
            raise _az.AWSError(
                f"Re-register of {source_ami_id} as '{name}' ended in state '{state}': {reason}"
            )
        if time.time() - started > timeout:
            raise _az.AWSError(
                f"Re-register {new_ami_id} (rename of {source_ami_id}) timed out after "
                f"{timeout}s (last state: {state or 'unknown'})"
            )
        time.sleep(poll_interval)

    if progress_cb:
        progress_cb(f"Renamed AMI available: {new_ami_id}; removing temporary {source_ami_id}")
    # Drop the temporary import-ami-… AMI, but KEEP the snapshot: the AMI we just
    # registered is backed by it. Deleting it would leave the promoted image
    # unlaunchable — an error that surfaces only when someone tries to boot it.
    # The rename already succeeded, so a leftover temp AMI is non-fatal — log via
    # the callback and keep the promote green rather than failing on cleanup.
    try:
        _az._deregister_ami_sync(region, source_ami_id, keep_snapshot_ids=shared_snapshot_ids)
    except Exception as e:
        if progress_cb:
            progress_cb(f"WARNING: could not clean up temporary AMI {source_ami_id}: {e}")
    return new_ami_id


def _import_image_from_vhd_sync(
    region: str,
    s3_bucket: str,
    s3_key: str,
    role_name: str,
    description: str,
    name: str,
    disk_format: str,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> dict:
    """Trigger ec2:ImportImage from an S3 object and poll until the import
    completes. Returns {task_id, image_id, status}. Mirrors
    `_export_image_to_vhd_sync`'s polling shape so the promote-flow Job sees
    matching status lines for both directions.

    If `name` is given, the auto-named ``import-ami-…`` produced by ImportImage
    is copied to a new AMI with that Name (its immutable Name can't be changed
    in place) and the temporary one is deregistered, so the promoted AMI ends
    up named like the Azure/GCP targets ({name}-{version}). `image_id` in the
    return is then the renamed AMI.

    The `vmimport` IAM service role (or whatever `role_name` points at) must
    trust vmie.amazonaws.com and have s3:GetObject on the bucket/key — same
    role used by export-image. AWS docs:
    https://docs.aws.amazon.com/vm-import/latest/userguide/required-permissions.html
    """
    import time
    ec2 = _az._get_ec2(region)

    if progress_cb:
        progress_cb(f"Starting AWS import-image from s3://{s3_bucket}/{s3_key} ({disk_format})")

    resp = ec2.import_image(
        Description=description or f"Imported by vm-cli-dashboard from s3://{s3_bucket}/{s3_key}",
        DiskContainers=[{
            "Description": description or "promote target",
            "Format": disk_format.upper(),
            "UserBucket": {"S3Bucket": s3_bucket, "S3Key": s3_key},
        }],
        RoleName=role_name,
    )
    task_id = resp["ImportTaskId"]
    if progress_cb:
        progress_cb(f"Import task created: {task_id}")

    started = time.time()
    last_progress = ""
    while True:
        tasks = ec2.describe_import_image_tasks(ImportTaskIds=[task_id]).get("ImportImageTasks", [])
        if not tasks:
            raise _az.AWSError(f"Import task {task_id} disappeared")
        task = tasks[0]
        status = (task.get("Status") or "").lower()
        msg = task.get("StatusMessage") or task.get("Progress") or ""
        if msg and msg != last_progress and progress_cb:
            progress_cb(f"Import {task_id}: {status} ({msg})")
            last_progress = msg

        if status == "completed":
            image_id = task.get("ImageId")
            if progress_cb:
                progress_cb(f"Import complete: {image_id}")
            if name:
                # Give the AMI its {name}-{version} identity — ImportImage names
                # it import-ami-… and that Name is immutable, so copy + rename.
                image_id = _copy_and_rename_ami_sync(
                    ec2, region, image_id, name, description,
                    poll_interval, timeout, progress_cb,
                )
            return {"task_id": task_id, "image_id": image_id, "status": status}
        if status in ("cancelled", "deleted", "cancelling", "deleting"):
            raise _az.AWSError(f"Import task {task_id} ended in state '{status}': {msg}")
        if status == "failed":
            raise _az.AWSError(f"Import task {task_id} failed: {msg}")

        if time.time() - started > timeout:
            raise _az.AWSError(f"Import task {task_id} timed out after {timeout}s (last status: {status})")

        time.sleep(poll_interval)


async def import_image_from_vhd(
    region: str,
    s3_bucket: str,
    s3_key: str,
    role_name: str = "vmimport",
    description: str = "",
    name: str = "",
    disk_format: str = "vhd",
    poll_interval: int = 30,
    timeout: int = 7200,
    progress_cb=None,
) -> dict:
    """Import a VHD (or other supported format) from S3 into a new AMI.
    Returns {task_id, image_id, status}. Polls until terminal state.

    If `name` is given, the imported AMI is copied to a new AMI with that Name
    (ImportImage auto-names it import-ami-…, and the Name is immutable) and the
    temporary one is removed; `image_id` is then the renamed AMI."""
    try:
        return await _az._to_thread(
            _import_image_from_vhd_sync,
            region, s3_bucket, s3_key, role_name, description, name,
            disk_format, poll_interval, timeout, progress_cb,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to import s3://{s3_bucket}/{s3_key}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── ECS Promote-runner task ──────────────────────────────────────────────────

def _run_promote_runner_ecs_sync(
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    ephemeral_storage_gib: int,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    task_role_arn: str,
    runner_args: list,
    job_id: str,
    poll_seconds_max: int = 7200,
) -> tuple:
    """Launch the promote-runner ECS Fargate task and wait for it to stop.
    Returns (exit_code, log_output).

    Modelled on `_run_ecs_ansible_sync` — same task-def-register / run-task /
    poll-describe-tasks / pull-CloudWatch-logs shape. The runner image,
    command-line args, and IAM are the only meaningful differences.

    runner_args is the argv list passed to the container's entrypoint
    (e.g. ["--source-url", "https://…", "--target", "s3", ...]). The
    dashboard pre-signs the source URL and assembles the args list; we
    don't validate the shape here.
    """
    import time
    ecs = _az._get_ecs(region)
    logs_client = _az.aws_client("logs", region)
    log_group = "/ecs/promote-runner"
    log_stream_prefix = f"promote/{job_id[:8]}"

    try:
        logs_client.create_log_group(logGroupName=log_group)
    except _az.ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise

    td_kwargs: dict = dict(
        family=task_family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu=str(cpu),
        memory=str(memory),
        # Without this, Fargate gives the task its implicit 20 GiB ephemeral
        # volume — shared with the runner image's own layers. The runner writes
        # the whole source disk to /tmp, so a 17 GiB VHD left libguestfs no room
        # to build its supermin appliance and virt-customize died with
        # "supermin exited with error status 1" (which looks like a corrupt image,
        # not a full disk). Sizing it explicitly is the fix; the caller validates
        # the 21-200 GiB Fargate range.
        ephemeralStorage={"sizeInGiB": int(ephemeral_storage_gib)},
        containerDefinitions=[{
            "name": "promote-runner",
            "image": image,
            "essential": True,
            # ECS Fargate launches the container's entrypoint with this argv
            # appended. Our Dockerfile sets ENTRYPOINT to the python script,
            # so `command` here becomes argparse argv.
            "command": list(runner_args),
            "logConfiguration": {
                "logDriver": "awslogs",
                "options": {
                    "awslogs-group": log_group,
                    "awslogs-region": region,
                    "awslogs-stream-prefix": log_stream_prefix,
                },
            },
        }],
    )
    if execution_role_arn:
        td_kwargs["executionRoleArn"] = execution_role_arn
    if task_role_arn:
        # The runner uses this role for S3 write to the staging bucket.
        td_kwargs["taskRoleArn"] = task_role_arn

    td_resp = ecs.register_task_definition(**td_kwargs)
    task_def_arn = td_resp["taskDefinition"]["taskDefinitionArn"]

    ecs.create_cluster(clusterName=cluster)

    run_resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=task_def_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id] if subnet_id else [],
            "securityGroups": security_group_ids or [],
            # Public IP is needed to reach the presigned source URL when the
            # subnet doesn't have a NAT gateway. Operators with a NAT can
            # switch this off via subnet routing.
            "assignPublicIp": "ENABLED",
        }},
        count=1,
    )

    tasks = run_resp.get("tasks", [])
    if not tasks:
        raise _az.AWSError(f"ECS promote-runner task failed to start: {run_resp.get('failures', [])}")
    task_arn = tasks[0]["taskArn"]
    task_id = task_arn.split("/")[-1]

    # Poll until STOPPED. VHD transfers of 10+ GB can take a while so the
    # default cap of 2 hours is generous; caller can shrink for tests.
    exit_code = 1
    waited = 0
    while waited < poll_seconds_max:
        desc = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])
        t = desc.get("tasks", [{}])[0]
        if t.get("lastStatus") == "STOPPED":
            for c in t.get("containers", []):
                if c.get("name") == "promote-runner":
                    ec = c.get("exitCode")
                    exit_code = ec if ec is not None else 1
                    break
            break
        time.sleep(10)
        waited += 10

    output = ""
    try:
        log_stream = f"{log_stream_prefix}/promote-runner/{task_id}"
        log_resp = logs_client.get_log_events(
            logGroupName=log_group,
            logStreamName=log_stream,
            startFromHead=True,
        )
        output = "\n".join(e.get("message", "") for e in log_resp.get("events", []))
    except Exception as e:
        output = f"(failed to read CloudWatch logs: {e})"

    return (exit_code, output)


async def run_promote_runner_ecs(
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    ephemeral_storage_gib: int,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    task_role_arn: str,
    runner_args: list,
    job_id: str,
    poll_seconds_max: int = 7200,
) -> tuple:
    """Async wrapper around the ECS launch+poll. Returns (exit_code, log_output)."""
    try:
        return await _az._to_thread(
            _run_promote_runner_ecs_sync,
            region, cluster, task_family, image, cpu, memory,
            ephemeral_storage_gib,
            subnet_id, security_group_ids, execution_role_arn,
            task_role_arn, runner_args, job_id, poll_seconds_max,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to launch promote-runner ECS task: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
