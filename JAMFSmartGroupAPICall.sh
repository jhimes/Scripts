#!/bin/bash

JAMF_URL="https://apple.hhdev.psu.edu:8443"
API_USER="jamfapi"
API_PASS="CubeTimes80!"
GROUP_ID="118"

# 1. Request Bearer Token (Basic Auth endpoint)
ACCESS_TOKEN=$(curl -s -X POST -u "${API_USER}:${API_PASS}" \
  "${JAMF_URL}/api/v1/auth/token" | jq -r '.token')

if [[ -z "$ACCESS_TOKEN" || "$ACCESS_TOKEN" == "null" ]]; then
  echo "Failed to retrieve access token."
  exit 1
fi

# 2. Save Smart Computer Group JSON to a variable
GROUP_JSON=$(curl -s -X GET "${JAMF_URL}/api/v3/computer-groups/smart-group-membership/${GROUP_ID}" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Accept: application/json")

# Stop if the group is empty or returned an error
MEMBER_COUNT=$(echo "$GROUP_JSON" | jq '.members | length // 0')
if [[ "$MEMBER_COUNT" -eq 0 ]]; then
  echo "No members found or error returned: $GROUP_JSON"
  curl -s -X POST "${JAMF_URL}/api/v1/auth/invalidate-token" -H "Authorization: Bearer ${ACCESS_TOKEN}"
  exit 0
fi

# 3. Build RSQL filter (e.g., id=="597",id=="598") and fetch inventory details
RSQL_FILTER=$(echo "$GROUP_JSON" | jq -r '[.members[] | "id==\"\(.)\""] | join(",")')

curl -s -G "${JAMF_URL}/api/v1/computers-inventory" \
  --data-urlencode "section=GENERAL" \
  --data-urlencode "section=HARDWARE" \
  --data-urlencode "section=USER_AND_LOCATION" \
  --data-urlencode "page-size=1000" \
  --data-urlencode "filter=${RSQL_FILTER}" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Accept: application/json" | jq '.results[] | {id, name: .general.name, serial: .hardware.serialNumber, username: .userAndLocation.username}'

# 4. Invalidate the token AFTER all API calls complete
curl -s -X POST "${JAMF_URL}/api/v1/auth/invalidate-token" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}"
