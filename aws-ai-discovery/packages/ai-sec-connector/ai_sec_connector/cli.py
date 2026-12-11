"""CLI (`ai-sec`) for ai-sec-connector."""

from __future__ import annotations

import argparse
import json
import sys

from ai_sec_connector.client import AISecurityConnector, ConnectorError


def _connector_from_state(args: argparse.Namespace) -> AISecurityConnector:
    c = AISecurityConnector(
        control_room_url=getattr(args, "control_room_url", None) or "http://127.0.0.1:8000",
        aws_profile=getattr(args, "profile", None),
        region=getattr(args, "region", None) or "ap-south-1",
        role_arn=getattr(args, "role_arn", None),
        external_id=getattr(args, "external_id", None),
    )
    st = c._load_state()
    if st:
        c.control_room_url = getattr(args, "control_room_url", None) or st.get("control_room_url", c.control_room_url)
        c.aws_profile = getattr(args, "profile", None) or st.get("aws_profile")
        c.region = getattr(args, "region", None) or st.get("region", c.region)
        c.role_arn = getattr(args, "role_arn", None) or st.get("role_arn")
        c.external_id = getattr(args, "external_id", None) or st.get("external_id")
        c.connector_id = st.get("connector_id")
        c.connector_token = st.get("connector_token")
        c.tenant_id = st.get("tenant_id", c.tenant_id)
    return c


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ai-sec", description="AI Security Control Room AWS Connector CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_cfg = sub.add_parser("configure", help="Save Control Room URL, AWS profile, and region.")
    p_cfg.add_argument("--control-room-url", default="http://127.0.0.1:8000")
    p_cfg.add_argument("--profile", default=None)
    p_cfg.add_argument("--region", default="ap-south-1")
    p_cfg.add_argument("--role-arn", default=None)
    p_cfg.add_argument("--external-id", default=None)

    p_conn = sub.add_parser("connect", help="Connect a cloud provider (aws).")
    p_conn.add_argument("provider", choices=["aws"])
    p_conn.add_argument("--control-room-url", default=None)
    p_conn.add_argument("--profile", default=None)
    p_conn.add_argument("--region", default=None)
    p_conn.add_argument("--role-arn", default=None)
    p_conn.add_argument("--external-id", default=None)

    sub.add_parser("status", help="Show local connector status.")
    sub.add_parser("scan", help="Run read-only AWS discovery locally.")
    sub.add_parser("sync", help="Discover and sync inventory to Control Room.")
    sub.add_parser("disconnect", help="Revoke token and remove local connector state.")
    sub.add_parser("doctor", help="Check AWS STS and Control Room connectivity.")

    args = parser.parse_args(argv)
    try:
        if args.command == "configure":
            c = _connector_from_state(args)
            st = c._load_state()
            st.update(
                {
                    "control_room_url": args.control_room_url,
                    "aws_profile": args.profile,
                    "region": args.region,
                    "role_arn": args.role_arn,
                    "external_id": args.external_id,
                }
            )
            c._save_state(st)
            print(json.dumps({"configured": True, "region": args.region, "control_room_url": args.control_room_url}, indent=2))
            return 0

        c = _connector_from_state(args)
        if args.command == "connect":
            print(json.dumps(c.connect(), indent=2))
        elif args.command == "status":
            print(json.dumps(c.status(), indent=2))
        elif args.command == "scan":
            print(json.dumps(c.discover(), indent=2))
        elif args.command == "sync":
            print(json.dumps(c.sync(), indent=2))
        elif args.command == "disconnect":
            print(json.dumps(c.disconnect(), indent=2))
        elif args.command == "doctor":
            res = c.doctor()
            print(json.dumps(res, indent=2))
            return 0 if res["healthy"] else 1
        return 0
    except ConnectorError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
