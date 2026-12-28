#!/usr/bin/env bash
# Builds the server and deploys it to Cloud Run. Creates what is missing, so the
# first run sets everything up and later runs only ship a new version.
#
#   PROJECT=my-gcp-project ./deploy.sh
set -euo pipefail
cd "$(dirname "$0")"

: "${PROJECT:?Set PROJECT to your Google Cloud project id}"
REGION=${REGION:-us-west1} # next to Things Cloud, and in the Cloud Storage free tier
SERVICE=${SERVICE:-things-mcp}
BUCKET=${BUCKET:-$PROJECT-$SERVICE}
export CLOUDSDK_CORE_PROJECT=$PROJECT CLOUDSDK_CORE_DISABLE_PROMPTS=1

account=$SERVICE@$PROJECT.iam.gserviceaccount.com
image=$REGION-docker.pkg.dev/$PROJECT/$SERVICE/server:$(date -u +%Y%m%d-%H%M%S)
number=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')
url=https://$SERVICE-$number.$REGION.run.app

gcloud services enable run.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com secretmanager.googleapis.com storage.googleapis.com

exists() { "$@" >/dev/null 2>&1; }

exists gcloud artifacts repositories describe "$SERVICE" --location="$REGION" ||
  gcloud artifacts repositories create "$SERVICE" --repository-format=docker --location="$REGION"

if ! exists gcloud iam service-accounts describe "$account"; then
  gcloud iam service-accounts create "$SERVICE" --display-name="Things MCP server"
  until exists gcloud iam service-accounts describe "$account"; do sleep 2; done
fi

if ! exists gcloud storage buckets describe "gs://$BUCKET"; then
  gcloud storage buckets create "gs://$BUCKET" --location="$REGION" --uniform-bucket-level-access --public-access-prevention --soft-delete-duration=0
  rules=$(mktemp)
  cat >"$rules" <<'JSON'
{"rule": [
  {"action": {"type": "Delete"}, "condition": {"age": 1, "matchesPrefix": ["codes/"]}},
  {"action": {"type": "Delete"}, "condition": {"age": 31, "matchesPrefix": ["refresh/"]}},
  {"action": {"type": "Delete"}, "condition": {"age": 8, "matchesPrefix": ["diagnoses/"]}}
]}
JSON
  gcloud storage buckets update "gs://$BUCKET" --lifecycle-file="$rules"
  rm "$rules"
fi
# The server may only touch objects in its own bucket and read its two secrets.
gcloud storage buckets add-iam-policy-binding "gs://$BUCKET" --member="serviceAccount:$account" --role=roles/storage.objectUser >/dev/null

secret() { # name, command that prints a new value
  if ! exists gcloud secrets describe "$SERVICE-$1"; then
    $2 | gcloud secrets create "$SERVICE-$1" --replication-policy=user-managed --locations="$REGION" --data-file=-
  fi
  gcloud secrets add-iam-policy-binding "$SERVICE-$1" --member="serviceAccount:$account" --role=roles/secretmanager.secretAccessor >/dev/null
}
new_key() { openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n'; }
secret jwt-secret new_key
secret credentials-key new_key

gcloud builds submit --tag="$image" --timeout=20m .

# One instance keeps an account's writes in order and its task graph in memory.
# It stops when idle, so it costs nothing while nobody uses it.
gcloud run deploy "$SERVICE" --image="$image" --region="$REGION" --service-account="$account" \
  --cpu=1 --memory=256Mi --min-instances=0 --max-instances=1 --concurrency=80 --timeout=300 --cpu-boost --execution-environment=gen1 \
  --set-env-vars="PUBLIC_URL=$url,BUCKET=$BUCKET" \
  --set-secrets="JWT_SECRET=$SERVICE-jwt-secret:latest,CREDENTIALS_KEY=$SERVICE-credentials-key:latest" \
  --no-invoker-iam-check # the server signs its own users in

curl -fsS "$url/"
