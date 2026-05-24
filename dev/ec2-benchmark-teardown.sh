#!/usr/bin/env bash
# EC2 benchmark teardown for Prudent Mesh 1k-node soak (Phase 2F, ADR-0058).
#
# Fetches any remaining logs from the benchmark instance and terminates it.
#
# Usage:
#   ./dev/ec2-benchmark-teardown.sh i-xxxxxxxxxxxxx

set -euo pipefail

INSTANCE_ID="${1:-}"
if [[ -z "${INSTANCE_ID}" ]]; then
    echo "Usage: $0 <instance-id>"
    echo ""
    echo "To find active benchmark instances:"
    echo '  aws ec2 describe-instances --filters "Name=tag:Project,Values=prudent" "Name=instance-state-name,Values=running" --query "Reservations[*].Instances[*].[InstanceId,PublicIpAddress,InstanceType,LaunchTime]" --output table'
    exit 1
fi

AWS_KEY_NAME="${AWS_KEY_NAME:-prudent-benchmark}"
AWS_KEY_PATH="${AWS_KEY_PATH:-$HOME/.ssh/${AWS_KEY_NAME}.pem}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PUBLIC_IP=$(aws ec2 describe-instances \
    --instance-ids "${INSTANCE_ID}" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' \
    --output text 2>/dev/null || echo "")

if [[ -n "${PUBLIC_IP}" && "${PUBLIC_IP}" != "None" ]]; then
    echo "Fetching remaining logs from ${PUBLIC_IP}..."
    scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${AWS_KEY_PATH}" \
        "ec2-user@${PUBLIC_IP}:/tmp/soak-output.log" "${REPO_ROOT}/dev/ec2-soak-${INSTANCE_ID}.log" 2>/dev/null || true
    scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${AWS_KEY_PATH}" \
        "ec2-user@${PUBLIC_IP}:/tmp/soak-metrics.csv" "${REPO_ROOT}/dev/ec2-metrics-${INSTANCE_ID}.csv" 2>/dev/null || true
fi

echo "Terminating instance ${INSTANCE_ID}..."
aws ec2 terminate-instances --instance-ids "${INSTANCE_ID}"

echo "Waiting for termination..."
aws ec2 wait instance-terminated --instance-ids "${INSTANCE_ID}"

echo "Instance ${INSTANCE_ID} terminated."
echo ""
echo "Local artifacts:"
ls -lh "${REPO_ROOT}/dev/ec2-"*"${INSTANCE_ID}"* 2>/dev/null || true
