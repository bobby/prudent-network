#!/usr/bin/env bash
# EC2 benchmark launcher for Prudent Mesh 1k-node soak (Phase 2F, ADR-0058).
#
# Launches a c8g.4xlarge (32 GB ARM Graviton) instance per L21,
# compiles the workspace in release mode, and runs the 1k-node soak
# test with 5% packet loss + 0.1% node churn.
#
# Prerequisites:
#   - AWS CLI configured with default credentials
#   - ssh key pair named "prudent-benchmark" in ~/.ssh/prudent-benchmark.pem
#   - Security group allowing inbound SSH (port 22) from your IP
#
# Usage:
#   export AWS_KEY_NAME=prudent-benchmark
#   export AWS_SECURITY_GROUP=sg-xxxxxxxx
#   export AWS_SUBNET=subnet-xxxxxxxx
#   ./dev/ec2-benchmark-launch.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

AWS_KEY_NAME="${AWS_KEY_NAME:-prudent-benchmark}"
AWS_KEY_PATH="${AWS_KEY_PATH:-$HOME/.ssh/${AWS_KEY_NAME}.pem}"
AWS_SECURITY_GROUP="${AWS_SECURITY_GROUP:-}"
AWS_SUBNET="${AWS_SUBNET:-}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c8g.4xlarge}"
AMI_ID="${AMI_ID:-ami-0abcdef1234567890}"  # Amazon Linux 2023 ARM64; override for your region
SOAK_TEST="${SOAK_TEST:-soak_1k_node}"
SOAK_DURATION_HOURS="${SOAK_DURATION_HOURS:-24}"

echo "=== Prudent Mesh EC2 Benchmark Launcher ==="
echo "Instance type: ${INSTANCE_TYPE}"
echo "Soak test:     ${SOAK_TEST}"
echo "Duration:      ${SOAK_DURATION_HOURS}h"
echo ""

if [[ -z "${AWS_SECURITY_GROUP}" ]]; then
    echo "ERROR: AWS_SECURITY_GROUP is not set."
    echo "Set it to a security group ID that allows inbound SSH (port 22)."
    exit 1
fi

if [[ "${AMI_ID}" == "ami-0abcdef1234567890" ]]; then
    echo "ERROR: AMI_ID is the placeholder default."
    echo "Set it to a valid Amazon Linux 2023 ARM64 AMI for your AWS region."
    echo "Example: export AMI_ID=ami-xxxxxxxxxxxxxxxxx"
    exit 1
fi

if [[ ! -f "${AWS_KEY_PATH}" ]]; then
    echo "ERROR: SSH key not found at ${AWS_KEY_PATH}"
    echo "Generate one with: aws ec2 create-key-pair --key-name ${AWS_KEY_NAME} --query 'KeyMaterial' --output text > ${AWS_KEY_PATH}"
    exit 1
fi

# ------------------------------------------------------------------
# Launch instance
# ------------------------------------------------------------------
echo "Launching ${INSTANCE_TYPE}..."
RUN_INSTANCES_OUTPUT=$(aws ec2 run-instances \
    --image-id "${AMI_ID}" \
    --instance-type "${INSTANCE_TYPE}" \
    --key-name "${AWS_KEY_NAME}" \
    --security-group-ids "${AWS_SECURITY_GROUP}" \
    --subnet-id "${AWS_SUBNET}" \
    --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":64,"VolumeType":"gp3"}}]' \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=prudent-mesh-benchmark},{Key=Project,Value=prudent},{Key=Phase,Value=2F}]" \
    --query 'Instances[0].InstanceId' \
    --output text)

INSTANCE_ID="${RUN_INSTANCES_OUTPUT}"
echo "Instance ID: ${INSTANCE_ID}"

# ------------------------------------------------------------------
# Wait for instance to be running
# ------------------------------------------------------------------
echo "Waiting for instance to enter 'running' state..."
aws ec2 wait instance-running --instance-ids "${INSTANCE_ID}"

# Get public IP
PUBLIC_IP=$(aws ec2 describe-instances \
    --instance-ids "${INSTANCE_ID}" \
    --query 'Reservations[0].Instances[0].PublicIpAddress' \
    --output text)

echo "Public IP: ${PUBLIC_IP}"
echo ""

# ------------------------------------------------------------------
# Wait for SSH
# ------------------------------------------------------------------
echo "Waiting for SSH (port 22)..."
for i in {1..30}; do
    if nc -z -w 1 "${PUBLIC_IP}" 22 2>/dev/null; then
        echo "SSH is up."
        break
    fi
    if [[ $i -eq 30 ]]; then
        echo "ERROR: SSH did not become available within 5 minutes."
        exit 1
    fi
    sleep 10
done

# ------------------------------------------------------------------
# Install Rust + dependencies on the instance
# ------------------------------------------------------------------
echo "Installing Rust on the instance..."
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${AWS_KEY_PATH}" "ec2-user@${PUBLIC_IP}" '
    set -e
    if ! command -v rustc &> /dev/null; then
        curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
        source "$HOME/.cargo/env"
    fi
    rustup target add aarch64-unknown-linux-gnu
    sudo yum update -y
    sudo yum install -y git gcc gcc-c++ make
'

# ------------------------------------------------------------------
# rsync repo to instance
# ------------------------------------------------------------------
echo "Syncing repository..."
rsync -az --exclude='target' --exclude='.git' \
    -e "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i ${AWS_KEY_PATH}" \
    "${REPO_ROOT}/" "ec2-user@${PUBLIC_IP}:~/prudent/"

# ------------------------------------------------------------------
# Run benchmark
# ------------------------------------------------------------------
echo "Running ${SOAK_TEST} soak for ${SOAK_DURATION_HOURS}h..."
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${AWS_KEY_PATH}" "ec2-user@${PUBLIC_IP}" \
    "cd ~/prudent && source \$HOME/.cargo/env && SOAK_NODE_COUNT=1000 SOAK_DURATION_SECS=86400 cargo test --release -p prudent-mesh --test ${SOAK_TEST} -- --ignored --nocapture 2>&1 | tee /tmp/soak-output.log" &
SSH_PID=$!

# ------------------------------------------------------------------
# Monitor memory while soak runs
# ------------------------------------------------------------------
echo "Monitoring memory via /proc/pid/status..."
echo "timestamp,vmrss_kb,vmhwm_kb,vmsize_kb" > "${REPO_ROOT}/dev/ec2-memory-${INSTANCE_ID}.csv"

monitor_memory() {
    while kill -0 "${SSH_PID}" 2>/dev/null; do
        ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${AWS_KEY_PATH}" "ec2-user@${PUBLIC_IP}" '
            PID=$(pgrep -f "soak_1k_node" | head -1)
            if [[ -n "$PID" && -d /proc/$PID ]]; then
                RSS=$(awk "/^VmRSS:/ {print \$2}" /proc/$PID/status)
                HWM=$(awk "/^VmHWM:/ {print \$2}" /proc/$PID/status)
                SIZE=$(awk "/^VmSize:/ {print \$2}" /proc/$PID/status)
                echo "$(date -u +%Y-%m-%dT%H:%M:%SZ),${RSS:-0},${HWM:-0},${SIZE:-0}"
            fi
        ' 2>/dev/null >> "${REPO_ROOT}/dev/ec2-memory-${INSTANCE_ID}.csv"
        sleep 60
    done
}

monitor_memory &
MONITOR_PID=$!

# ------------------------------------------------------------------
# Wait for soak to finish
# ------------------------------------------------------------------
wait "${SSH_PID}"
SSH_EXIT=$?

# Stop memory monitor
kill "${MONITOR_PID}" 2>/dev/null || true
wait "${MONITOR_PID}" 2>/dev/null || true

# ------------------------------------------------------------------
# Download results
# ------------------------------------------------------------------
echo ""
echo "=== Benchmark complete ==="
echo "Soak exit code: ${SSH_EXIT}"
echo ""

scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "${AWS_KEY_PATH}" \
    "ec2-user@${PUBLIC_IP}:/tmp/soak-output.log" "${REPO_ROOT}/dev/ec2-soak-${INSTANCE_ID}.log"

# Summarize memory
echo "Memory summary:"
if [[ -f "${REPO_ROOT}/dev/ec2-memory-${INSTANCE_ID}.csv" ]]; then
    tail -n +2 "${REPO_ROOT}/dev/ec2-memory-${INSTANCE_ID}.csv" | awk -F',' '
        { sum_rss += $2; count++; if ($2 > max_rss) max_rss = $2 }
        END { if (count > 0) printf "  Avg VmRSS: %.0f KB  Max VmRSS: %.0f KB  Samples: %d\n", sum_rss/count, max_rss, count }
    '
fi

echo ""
echo "Logs:"
echo "  Soak output:  dev/ec2-soak-${INSTANCE_ID}.log"
echo "  Memory trace: dev/ec2-memory-${INSTANCE_ID}.csv"
echo ""
echo "To teardown:"
echo "  AWS_KEY_NAME=${AWS_KEY_NAME} AWS_KEY_PATH=${AWS_KEY_PATH} ./dev/ec2-benchmark-teardown.sh ${INSTANCE_ID}"
echo ""

exit "${SSH_EXIT}"
