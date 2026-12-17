"""Security groups on EC2: the managed container node's group (converged ingress, released with the
last node), the OT demo cell's Purdue-zone groups and their assignment to instances, the
group lookup by name, and the inbound rule for an instance the dashboard already launched.

Split out of aws_service.py. Shared helpers (the EC2 client, the thread shim, the logger, the node
tag, AWSError and the botocore errors) are read through `_az` at call time, so a test that patches
them on aws_service still reaches this code. aws_service re-exports every name here."""
from typing import Optional


def _node_ingress_permissions(pairs) -> list:
    """Group ``(port, cidr)`` pairs into IpPermissions -- one per port, carrying every
    CIDR for it. Both the authorize and the revoke call take this shape, so grouping it
    once is what keeps the two halves of the diff from disagreeing."""
    by_port: dict = {}
    for port, cidr in sorted(pairs):
        by_port.setdefault(int(port), []).append(cidr)
    return [{"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
             "IpRanges": [{"CidrIp": c} for c in cidrs]}
            for p, cidrs in sorted(by_port.items())]


def _current_node_ingress(sg: dict, ports) -> set:
    """The ``(port, cidr)`` pairs currently allowed on the node's ports.

    Scoped to the node's own ports on purpose: a rule someone added by hand on another
    port is theirs, and revoking it would be this code quietly taking ownership of a
    group it only manages one aspect of.
    """
    wanted = {int(p) for p in ports}
    have = set()
    for perm in sg.get("IpPermissions") or []:
        if (perm.get("IpProtocol") or "").lower() != "tcp":
            continue
        frm, to = perm.get("FromPort"), perm.get("ToPort")
        if frm is None or frm != to or frm not in wanted:
            continue
        for r in perm.get("IpRanges") or []:
            if r.get("CidrIp"):
                have.add((frm, r["CidrIp"]))
    return have


def _ensure_node_security_group_sync(
    region: str, vpc_id: str, name: str, ports: list, source_cidrs: list,
    acme_open: bool = False,
) -> dict:
    """Make the node's security group allow exactly ``source_cidrs`` on ``ports``.

    The GCE analogue is one firewall rule that gets PATCHed, and whose absence means
    closed. A security group has no such single-shot replace, so the group is diffed:
    authorize what is missing, revoke what is no longer wanted. That difference matters
    for fail-closed -- an EMPTY source set revokes every rule rather than deleting the
    group, because a group attached to a running instance cannot be deleted. The node
    ends up unreachable either way, which is the contract callers key off ``opened`` for.
    """
    ec2 = _az._get_ec2(region)
    created = False
    sg_id = _find_security_group_id_sync(region, vpc_id, name)
    if not sg_id:
        if not source_cidrs and not acme_open:
            # Nothing to open and nothing to close. Creating an empty group here would
            # leave litter behind on an install that never finishes a deploy.
            return {"name": name, "id": "", "opened": False, "created": False}
        sg_id = ec2.create_security_group(
            GroupName=name, VpcId=vpc_id,
            Description="vm-dashboard managed node: source-restricted ingress",
        )["GroupId"]
        created = True
        try:
            ec2.create_tags(Resources=[sg_id], Tags=[
                {"Key": "Name", "Value": name},
                {"Key": "managed-by", "Value": _az._NODE_MANAGED_TAG},
            ])
        except (_az.ClientError, _az.BotoCoreError) as e:  # tags are cosmetic
            _az.logger.warning("node SG %s: tagging failed (continuing): %s", name, e)

    sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    have = _current_node_ingress(sg, ports)
    want = {(int(p), c) for p in ports for c in source_cidrs}
    # An ACME HTTP-01 challenge arrives from addresses Let's Encrypt does not publish,
    # so port 80 has to be open to the world while the source set keeps governing 443.
    # Folding it into `want` means the existing diff both adds it and, once ACME is
    # turned off, revokes it -- no separate lifecycle to get wrong.
    if acme_open:
        want.add((80, "0.0.0.0/0"))

    to_add, to_remove = want - have, have - want
    if to_add:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id, IpPermissions=_node_ingress_permissions(to_add))
    if to_remove:
        ec2.revoke_security_group_ingress(
            GroupId=sg_id, IpPermissions=_node_ingress_permissions(to_remove))
    return {"name": name, "id": sg_id, "opened": bool(source_cidrs), "created": created,
            "acme_open": bool(acme_open)}


async def ensure_node_security_group(
    region: str, *, vpc_id: str, name: str, ports: list, source_cidrs: list,
    acme_open: bool = False,
) -> dict:
    """Converge a managed node's ingress on ``source_cidrs``. Fail-closed on empty.

    ``acme_open`` additionally allows port 80 from anywhere for an ACME HTTP-01
    challenge, without widening the source set that governs the management ports.
    """
    try:
        return await _az._to_thread(
            _ensure_node_security_group_sync, region, vpc_id, name,
            list(ports), list(source_cidrs), acme_open,
        )
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to apply ingress for {name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _release_node_security_group_sync(region: str, vpc_id: str, name: str) -> bool:
    """Delete the node's own security group once nothing references it.

    A teardown revokes the group's rules while the instance is still terminating
    (fail-closed can't wait), which leaves an EMPTY group behind. That is not
    cosmetic: an unreferenced security group blocks a later VPC delete with an opaque
    DependencyViolation, and nothing else in the sandbox rollback claims it -- the
    group carries the dashboard's own tag, not the sandbox's.

    Retried rather than waited on, because the blocker is the terminating instance's
    ENI being released, and there is no waiter for that.
    """
    import time
    ec2 = _az._get_ec2(region)
    sg_id = _find_security_group_id_sync(region, vpc_id, name)
    if not sg_id:
        return True
    for attempt in range(12):
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return True
        except _az.ClientError as exc:
            code = (exc.response.get("Error") or {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if attempt == 11:
                _az.logger.warning(
                    "node SG %s (%s) is still referenced after termination — leaving it; "
                    "it will block a VPC delete until removed", name, sg_id)
                return False
            time.sleep(5)
    return False


async def release_node_security_group(region: str, *, vpc_id: str, name: str) -> bool:
    """Best-effort: remove the node's security group after its instance is gone."""
    try:
        return await _az._to_thread(_release_node_security_group_sync, region, vpc_id, name)
    except (_az.ClientError, _az.BotoCoreError) as e:
        _az.logger.warning("node SG %s: delete failed (continuing): %s", name, e)
        return False
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── OT demo cell: Purdue zoning, expressed as security groups ────────────────
# The GCP zoning is VPC firewall rules on network tags, ordered by priority: an 800
# EGRESS DENY that outranks the sandbox's on-demand 900 ALLOW. AWS has no priorities
# and no deny rules -- a security group is a pure allow-list -- so the same intent is
# expressed by what the group does NOT contain. That is simpler to read in a demo
# (`aws ec2 describe-security-groups` shows the whole boundary) and it removes the
# ordering caveat the GCP docs have to carry.
#
# The one thing it does NOT give for free is the plant's air gap. A security group is
# created with a default egress rule allowing everything to 0.0.0.0/0, so "no way out"
# has to be made true by revoking that rule -- which is why this helper manages the
# whole egress set rather than diffing a subset of it the way the node-ingress helper
# does for ports it was asked about.
#
# Ingress sources may be security GROUPS as well as CIDRs, which is the AWS analogue of
# GCP's source_tags: the PRA Gateway's group and the broker's group keep matching when
# either is replaced, where a pinned private address would not.
_OT_ZONE_DESCRIPTION = "vm-dashboard OT demo cell: Purdue zone"


def _ot_ingress_permissions(cidr_pairs, group_pairs) -> list:
    """``{(port, cidr)}`` and ``{(port, sg-id)}`` as one IpPermissions list, one entry
    per port. Authorize and revoke both take this shape, so building it once is what
    keeps the two halves of the diff from disagreeing."""
    by_port: dict = {}
    for port, cidr in cidr_pairs:
        by_port.setdefault(int(port), {"cidrs": [], "groups": []})["cidrs"].append(cidr)
    for port, gid in group_pairs:
        by_port.setdefault(int(port), {"cidrs": [], "groups": []})["groups"].append(gid)
    perms = []
    for port, sources in sorted(by_port.items()):
        perm = {"IpProtocol": "tcp", "FromPort": port, "ToPort": port}
        if sources["cidrs"]:
            perm["IpRanges"] = [{"CidrIp": c} for c in sorted(sources["cidrs"])]
        if sources["groups"]:
            perm["UserIdGroupPairs"] = [{"GroupId": g} for g in sorted(sources["groups"])]
        perms.append(perm)
    return perms


def _current_ot_ingress(sg: dict) -> tuple:
    """Every tcp ingress the group holds, as ``({(port, cidr)}, {(port, sg-id)})``.

    Unscoped, unlike ``_current_node_ingress``: this group exists only to BE the zone,
    so a rule on a port the zone does not name is drift to remove, not someone else's
    rule to leave alone.
    """
    cidrs, groups = set(), set()
    for perm in sg.get("IpPermissions") or []:
        if (perm.get("IpProtocol") or "").lower() != "tcp":
            continue
        frm, to = perm.get("FromPort"), perm.get("ToPort")
        if frm is None or frm != to:
            continue
        for r in perm.get("IpRanges") or []:
            if r.get("CidrIp"):
                cidrs.add((int(frm), r["CidrIp"]))
        for g in perm.get("UserIdGroupPairs") or []:
            if g.get("GroupId"):
                groups.add((int(frm), g["GroupId"]))
    return cidrs, groups


def _current_ot_egress(sg: dict) -> set:
    """Every egress rule the group holds, as ``{(protocol, port, cidr)}``.

    ``protocol`` is the literal AWS spelling, so the default allow-all arrives here as
    ``("-1", 0, "0.0.0.0/0")`` and is revoked like any other rule that is not wanted.
    Port 0 stands for "this protocol carries no port range", which is how ``-1`` and
    only ``-1`` is expressed.
    """
    have = set()
    for perm in sg.get("IpPermissionsEgress") or []:
        proto = (perm.get("IpProtocol") or "").lower()
        frm = perm.get("FromPort")
        port = 0 if frm is None else int(frm)
        for r in perm.get("IpRanges") or []:
            if r.get("CidrIp"):
                have.add((proto, port, r["CidrIp"]))
    return have


def _ot_egress_permissions(triples) -> list:
    """``{(protocol, port, cidr)}`` as an IpPermissions list."""
    by_key: dict = {}
    for proto, port, cidr in triples:
        by_key.setdefault((proto, int(port)), []).append(cidr)
    perms = []
    for (proto, port), cidrs in sorted(by_key.items()):
        perm = {"IpProtocol": proto,
                "IpRanges": [{"CidrIp": c} for c in sorted(cidrs)]}
        if proto != "-1":
            perm["FromPort"] = port
            perm["ToPort"] = port
        perms.append(perm)
    return perms


def _ensure_ot_zone_security_group_sync(
    region: str, vpc_id: str, name: str, ingress: list, egress: list,
) -> dict:
    """Create or converge one OT zone's security group.

    ``ingress`` is ``[{"port": int, "cidrs": [...], "group_ids": [...]}]`` and
    ``egress`` is ``[{"protocol": "tcp"|"udp", "port": int, "cidrs": [...]}]``. An
    EMPTY ``egress`` is the plant floor's air gap and is honoured exactly: every
    egress rule is revoked, including the allow-all AWS creates the group with.
    """
    ec2 = _az._get_ec2(region)
    created = False
    sg_id = _find_security_group_id_sync(region, vpc_id, name)
    if not sg_id:
        sg_id = ec2.create_security_group(
            GroupName=name, VpcId=vpc_id, Description=_OT_ZONE_DESCRIPTION,
        )["GroupId"]
        created = True
        try:
            ec2.create_tags(Resources=[sg_id], Tags=[
                {"Key": "Name", "Value": name},
                {"Key": "managed-by", "Value": _az._NODE_MANAGED_TAG},
            ])
        except (_az.ClientError, _az.BotoCoreError) as e:  # tags are cosmetic
            _az.logger.warning("OT zone SG %s: tagging failed (continuing): %s", name, e)

    want_cidrs = {(int(r["port"]), c) for r in ingress for c in (r.get("cidrs") or [])}
    want_groups = {(int(r["port"]), g) for r in ingress for g in (r.get("group_ids") or [])}
    want_egress = {((r.get("protocol") or "tcp"), int(r["port"]), c)
                   for r in egress for c in (r.get("cidrs") or [])}

    sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    have_cidrs, have_groups = _current_ot_ingress(sg)
    have_egress = _current_ot_egress(sg)

    add = _ot_ingress_permissions(want_cidrs - have_cidrs, want_groups - have_groups)
    if add:
        ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=add)
    drop = _ot_ingress_permissions(have_cidrs - want_cidrs, have_groups - want_groups)
    if drop:
        ec2.revoke_security_group_ingress(GroupId=sg_id, IpPermissions=drop)

    add_e = _ot_egress_permissions(want_egress - have_egress)
    if add_e:
        ec2.authorize_security_group_egress(GroupId=sg_id, IpPermissions=add_e)
    # Last, and never skipped: until this runs a freshly created group still carries
    # the allow-all AWS gave it, which is the opposite of what a plant cell claims.
    drop_e = _ot_egress_permissions(have_egress - want_egress)
    if drop_e:
        ec2.revoke_security_group_egress(GroupId=sg_id, IpPermissions=drop_e)

    return {"name": name, "id": sg_id, "created": created,
            "ingress": len(want_cidrs) + len(want_groups), "egress": len(want_egress)}


async def ensure_ot_zone_security_group(
    region: str, *, vpc_id: str, name: str, ingress: list, egress: list,
) -> dict:
    """Converge one OT zone's security group on exactly ``ingress`` and ``egress``.

    Unlike :func:`ensure_node_security_group` this reconciles rather than creating and
    walking away, because the Entitle destination set can change under a running cell
    and a stale allow-list is the failure this whole feature exists to avoid. The GCP
    side cannot do that (``ensure_segmentation_rule`` is create-only) and carries a
    hash in the rule name instead; here the group's name can stay stable.
    """
    try:
        return await _az._to_thread(_ensure_ot_zone_security_group_sync, region, vpc_id,
                                name, list(ingress), list(egress))
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to apply the OT zone {name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _set_instance_security_groups_sync(region: str, instance_id: str,
                                       group_ids: list) -> list:
    # `_instance_security_groups_sync` is the SPIRE lab's reader, defined further down
    # and reused rather than copied: it already raises rather than returning an empty
    # list for a missing instance, which is what we want before replacing anything.
    previous = _instance_security_groups_sync(region, instance_id)
    ec2 = _az._get_ec2(region)
    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=list(group_ids))
    return previous


async def set_instance_security_groups(region: str, *, instance_id: str,
                                       group_ids: list) -> list:
    """REPLACE an instance's security groups, returning the set it had before.

    Replace, not add, and that is the whole point. Security groups union their allows,
    so attaching a restrictive group to an instance that still carries a permissive one
    restricts precisely nothing -- the zone would read correctly in the console and
    enforce nothing at all. Fencing a cell into a Purdue zone therefore means its
    groups BECOME the zone, and the previous set is returned so the job row can record
    what was displaced.
    """
    if not group_ids:
        raise _az.AWSError("refusing to leave an instance with no security group at all")
    try:
        return await _az._to_thread(_set_instance_security_groups_sync, region,
                                instance_id, list(group_ids))
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to set security groups on {instance_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


async def delete_ot_zone_security_group(region: str, *, vpc_id: str, name: str) -> bool:
    """Best-effort removal of one OT zone's group once its instance is gone.

    Same retry-on-DependencyViolation shape as :func:`release_node_security_group`: the
    blocker is the terminating instance's ENI, which has no waiter.
    """
    return await release_node_security_group(region, vpc_id=vpc_id, name=name)


def _find_security_group_id_sync(region: str, vpc_id: str, name: str) -> Optional[str]:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [name]},
        {"Name": "vpc-id", "Values": [vpc_id]},
    ])
    sgs = resp.get("SecurityGroups")
    return sgs[0]["GroupId"] if sgs else None


async def find_security_group_id(region: str, *, vpc_id: str, name: str) -> Optional[str]:
    """Return the id of the SG named ``name`` in ``vpc_id`` (or None)."""
    try:
        return await _az._to_thread(_find_security_group_id_sync, region, vpc_id, name)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to look up security group {name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── Inbound access to an instance the dashboard already launched ──────────────
# `ensure_node_security_group` above converges a group the LAUNCHER then attaches to a
# new node. This is the other case: an instance that already exists, whose groups we did
# not create and must not replace. It is what the SPIRE lab needs — the runbook's "cloud
# gate" — and unlike the other two clouds there is no separate resource to make or
# delete, because a security group attached to a running instance cannot be removed.


def _instance_security_groups_sync(region: str, instance_id: str) -> list:
    """The instance's security group ids, in the order EC2 reports them."""
    ec2 = _az._get_ec2(region)
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    for res in reservations:
        for inst in res.get("Instances") or []:
            groups = [g["GroupId"] for g in (inst.get("SecurityGroups") or [])
                      if g.get("GroupId")]
            if not groups:
                raise _az.AWSError(f"EC2 instance {instance_id} has no security group")
            return groups
    raise _az.AWSError(f"EC2 instance {instance_id} not found in {region}")


def _ensure_instance_inbound_rule_sync(region: str, instance_id: str, ports: list,
                                       source_cidrs: list) -> dict:
    """Converge ingress on ``ports`` for an existing instance.

    **Which group gets the rule matters.** An instance may carry several, and any one of
    them permitting the traffic is enough for EC2 — so the group already holding a rule
    for these ports is preferred, and only otherwise the first. Writing to a different
    group on every call would accumulate the same permission in several places and make
    the close path miss one.

    Fail-closed on an empty ``source_cidrs`` means revoking across **every** attached
    group rather than just the chosen one: closing has to be thorough or it has not
    happened. Only the managed ports are touched — a rule someone added by hand on
    another port is theirs (see `_current_node_ingress`).
    """
    ec2 = _az._get_ec2(region)
    group_ids = _instance_security_groups_sync(region, instance_id)
    groups = ec2.describe_security_groups(GroupIds=group_ids)["SecurityGroups"]

    if not source_cidrs:
        closed = []
        for sg in groups:
            have = _current_node_ingress(sg, ports)
            if have:
                ec2.revoke_security_group_ingress(
                    GroupId=sg["GroupId"],
                    IpPermissions=_node_ingress_permissions(have))
                closed.append(sg["GroupId"])
        return {"group_id": ",".join(closed), "opened": False, "created": False,
                "groups_closed": closed}

    chosen = next((sg for sg in groups if _current_node_ingress(sg, ports)), groups[0])
    have = _current_node_ingress(chosen, ports)
    want = {(int(p), c) for p in ports for c in source_cidrs}
    to_add, to_remove = want - have, have - want
    if to_add:
        ec2.authorize_security_group_ingress(
            GroupId=chosen["GroupId"], IpPermissions=_node_ingress_permissions(to_add))
    if to_remove:
        ec2.revoke_security_group_ingress(
            GroupId=chosen["GroupId"], IpPermissions=_node_ingress_permissions(to_remove))
    return {"group_id": chosen["GroupId"], "opened": True, "created": False,
            "groups_closed": []}


async def ensure_instance_inbound_rule(region: str, instance_id: str, *, ports: list,
                                       source_cidrs: list,
                                       description: str = "") -> dict:
    """Open (or close) ``ports`` inbound to an existing instance from ``source_cidrs``.

    ``description`` is accepted for shape parity with the Azure and GCP calls, which
    name a rule resource. EC2 has no such resource — a permission belongs to the group —
    so it is deliberately unused rather than written into an IpRange description, where
    it would make otherwise-identical permissions compare unequal on the close path.

    Fail-closed: an empty ``source_cidrs`` revokes the managed ports on every attached
    group and returns ``opened: False``.
    """
    _ = description
    try:
        return await _az._to_thread(
            _ensure_instance_inbound_rule_sync, region, instance_id,
            list(ports), list(source_cidrs))
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(
            f"Failed to apply inbound rule for instance {instance_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
