#!/usr/bin/env bash
set -euo pipefail

# Made by Johnny Himes 12-2-2026. Run this from the CodeRunner app. It will prompt you for the jamfapi password and the ServiceNow password. It will them pull the SmartGroup members and create a JSON file that can then be pushed to Service Now to create "incident" tickets.

# --- Mode & Ticket Text Configuration ---
# Change DRY_RUN to false to run the script to SNOW. Leave it to true to export a JSON that you can verify the data before submitting it
DRY_RUN="true"
# Put in here what you want the subject line to contain for this ticket. The name of the VULN is fine.
CUSTOM_DESCRIPTION="Requires macOS security update"
OUTPUT_FILE="$HOME/Desktop/servicenow_tickets_$(date +%Y%m%d_%H%M%S).json"

# --- Jamf Configuration ---
JAMF_URL="https://apple.hhdev.psu.edu:8443"
JAMF_USER="jamfapi"
#GROUP_ID - found here: https://apple.hhdev.psu.edu:8443/smartComputerGroups.html?id=133&o=r  The GROUP_ID here is 133
GROUP_ID="118"

# --- ServiceNow Configuration ---
SN_BASE_URL="https://psudev.service-now.com"
SN_INCIDENT_URL="${SN_BASE_URL}/api/now/table/incident"
SN_USER_URL="${SN_BASE_URL}/api/now/table/sys_user"
SN_USER="your_sn_user"

# --- ServiceNow Static Field Values ---
SN_SERVICE_OFFERING="your_service_offering_sys_id"
SN_ASSIGNMENT_GROUP="your_assignment_group_sys_id"
SN_U_TYPE="Incident"          # "Incident" or "Request"
SN_CONTACT_TYPE="direct-entry"

# Helper function: Native macOS dialog for masked password input
prompt_password() {
  local prompt_text="$1"
  osascript -e "display dialog \"${prompt_text}\" default answer \"\" with hidden answer buttons {\"Cancel\", \"OK\"} default button \"OK\"" \
            -e "text returned of result" 2>/dev/null
}

# Prompt for both passwords (SN password is needed even in DRY_RUN to look up user sys_ids)
JAMF_PASS=$(prompt_password "Enter Jamf password for user '${JAMF_USER}':") || {
  echo "Jamf password prompt canceled." >&2
  exit 1
}

SN_PASS=$(prompt_password "Enter ServiceNow password for user '${SN_USER}':") || {
  echo "ServiceNow password prompt canceled." >&2
  exit 1
}

# 1. Request Jamf Bearer Token
ACCESS_TOKEN=$(curl -s -X POST -u "${JAMF_USER}:${JAMF_PASS}" \
  "${JAMF_URL}/api/v1/auth/token" | jq -r '.token')

if [[ -z "$ACCESS_TOKEN" || "$ACCESS_TOKEN" == "null" ]]; then
  echo "Failed to retrieve Jamf access token. Check your username/password." >&2
  exit 1
fi

cleanup() {
  curl -s -X POST "${JAMF_URL}/api/v1/auth/invalidate-token" \
    -H "Authorization: Bearer ${ACCESS_TOKEN}" > /dev/null
}
trap cleanup EXIT

# 2. Fetch Smart Computer Group Membership
GROUP_JSON=$(curl -s -X GET "${JAMF_URL}/api/v3/computer-groups/smart-group-membership/${GROUP_ID}" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Accept: application/json")

MEMBER_COUNT=$(echo "$GROUP_JSON" | jq '.members | length // 0')
if [[ "$MEMBER_COUNT" -eq 0 ]]; then
  echo "No members found or error returned: $GROUP_JSON"
  exit 0
fi

# 3. Fetch Jamf Inventory
RSQL_FILTER=$(echo "$GROUP_JSON" | jq -r '[.members[] | "id==\"\(.)\""] | join(",")')

INVENTORY_JSON=$(curl -s -G "${JAMF_URL}/api/v1/computers-inventory" \
  --data-urlencode "section=GENERAL" \
  --data-urlencode "section=HARDWARE" \
  --data-urlencode "section=USER_AND_LOCATION" \
  --data-urlencode "page-size=1000" \
  --data-urlencode "filter=${RSQL_FILTER}" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Accept: application/json")

# 4. Build Payloads & Resolve User sys_id via ServiceNow
echo "Resolving ServiceNow user sys_ids and building payloads..."
PAYLOADS_NDJSON=""

while IFS= read -r COMPUTER; do
  JAMF_ID=$(echo "$COMPUTER" | jq -r '.id')
  COMP_NAME=$(echo "$COMPUTER" | jq -r '.general.name // "Unknown"')
  SERIAL=$(echo "$COMPUTER" | jq -r '.hardware.serialNumber // "N/A"')
  RAW_USER=$(echo "$COMPUTER" | jq -r '.userAndLocation.username // ""')

  # Strip @psu.edu if present so user_name matches Penn State Access ID (e.g., cob16)
  PSU_ID="${RAW_USER%@*}"
  DISPLAY_USER="${PSU_ID:-Unassigned}"
  CALLER_SYS_ID=""

  # Query: https://psudev.service-now.com/api/now/table/sys_user?sysparm_limit=1&user_name=<PSU_ID>
  if [[ -n "$PSU_ID" ]]; then
    USER_LOOKUP=$(curl -s -G "$SN_USER_URL" \
      --data-urlencode "sysparm_limit=1" \
      --data-urlencode "user_name=${PSU_ID}" \
      --data-urlencode "sysparm_fields=sys_id" \
      -H "Accept: application/json" \
      -u "${SN_USER}:${SN_PASS}")

    CALLER_SYS_ID=$(echo "$USER_LOOKUP" | jq -r '.result[0].sys_id // ""')

    if [[ -z "$CALLER_SYS_ID" ]]; then
      echo "Warning: No ServiceNow sys_id found for user_name='${PSU_ID}' (${COMP_NAME})" >&2
    fi
  fi

  # Construct JSON object with exact schema & character limits
  ITEM_JSON=$(jq -n \
    --arg user "$DISPLAY_USER" \
    --arg comp "$COMP_NAME" \
    --arg custom_desc "$CUSTOM_DESCRIPTION" \
    --arg jamf_id "$JAMF_ID" \
    --arg serial "$SERIAL" \
    --arg caller_id "$CALLER_SYS_ID" \
    --arg service_offering "$SN_SERVICE_OFFERING" \
    --arg u_type "$SN_U_TYPE" \
    --arg contact_type "$SN_CONTACT_TYPE" \
    --arg assignment_group "$SN_ASSIGNMENT_GROUP" \
    '{
      caller_id: $caller_id,
      service_offering: $service_offering,
      u_type: $u_type,
      short_description: (($user + " - " + $comp + " - " + $custom_desc) | .[0:160]),
      description: ((
        "Jamf ID: " + $jamf_id + "\n" +
        "Computer Name: " + $comp + "\n" +
        "Serial Number: " + $serial + "\n" +
        "Assigned User: " + $user
      ) | .[0:4000]),
      contact_type: $contact_type,
      assignment_group: $assignment_group
    }')

  PAYLOADS_NDJSON+="${ITEM_JSON}"$'\n'

done < <(echo "$INVENTORY_JSON" | jq -c '.results[]')

# Combine into a single JSON array and save to Desktop
echo "$PAYLOADS_NDJSON" | jq -s '.' > "$OUTPUT_FILE"

TICKET_COUNT=$(jq 'length' "$OUTPUT_FILE")
echo "Saved ${TICKET_COUNT} formatted ticket payloads to: ${OUTPUT_FILE}"

# Automatically open in CodeRunner for review
open -a "CodeRunner" "$OUTPUT_FILE"

# 5. Stop here if DRY_RUN is enabled
if [[ "$DRY_RUN" == "true" ]]; then
  echo "DRY_RUN is enabled. Review the file in CodeRunner, then set DRY_RUN=\"false\" to submit."
  exit 0
fi

# 6. Loop through the saved JSON file and submit each ticket to ServiceNow
jq -c '.[]' "$OUTPUT_FILE" | while IFS= read -r SN_PAYLOAD; do

  SHORT_DESC=$(echo "$SN_PAYLOAD" | jq -r '.short_description')

  RESPONSE=$(curl -s -w "\n%{http_code}" -X POST "$SN_INCIDENT_URL" \
    -H "Accept: application/json" \
    -H "Content-Type: application/json" \
    -u "${SN_USER}:${SN_PASS}" \
    --data-binary "$SN_PAYLOAD")

  HTTP_BODY=$(echo "$RESPONSE" | sed '$d')
  HTTP_STATUS=$(echo "$RESPONSE" | tail -n1)

  if [[ "$HTTP_STATUS" -eq 201 ]]; then
    TICKET_NUM=$(echo "$HTTP_BODY" | jq -r '.result.number')
    echo "Created ${TICKET_NUM} -> ${SHORT_DESC}"
  else
    echo "Failed (HTTP ${HTTP_STATUS}) for '${SHORT_DESC}': ${HTTP_BODY}" >&2
  fi

done
