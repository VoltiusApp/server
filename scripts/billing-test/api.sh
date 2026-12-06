# usage: api.sh <uid-suffix> <METHOD> <path> [json]
U=00000000-0000-4000-8000-0000000000$1
T=$(python3 "$(dirname "$0")/tok.py" $U ${TIER:-free})
curl -s -X $2 "localhost:18099$3" -H "Authorization: Bearer $T" -H "Content-Type: application/json" ${4:+-d "$4"} -w "  [HTTP %{http_code}]\n"
