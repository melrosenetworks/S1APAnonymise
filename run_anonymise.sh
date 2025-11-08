#!/usr/bin/env bash
# Melrose Networks (Melrose Labs Ltd) - https://melrosenetworks.com
# Date: 2025-11-08
# Support: support@melrosenetworks.com
# Disclaimer: Provided "as is" without warranty; use at your own risk.
# Title: run_anonymise.sh
# Description: Run the S1AP anonymiser and verify output (IMSIs, NAS), then
# generate basic procedure-code counts and summaries using tshark.
set -euo pipefail

usage() {
	echo "Usage: $0 -i INPUT_PCAP(,pcapng) -o OUTPUT_PCAP" >&2
	exit 2
}

INPUT=""
OUTPUT=""
while getopts ":i:o:" opt; do
	case "$opt" in
		i) INPUT="$OPTARG" ;;
		o) OUTPUT="$OPTARG" ;;
		*) usage ;;
	esac
done
shift $((OPTIND-1))
[ -z "${INPUT}" ] && usage
[ -z "${OUTPUT}" ] && usage

# Move to script directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

# Optional venv activation if present
if [ -f ".venv/bin/activate" ]; then
	# shellcheck disable=SC1091
	source ".venv/bin/activate"
fi

if ! command -v python >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
	echo "Error: python not found on PATH" >&2
	exit 1
fi
if ! command -v tshark >/dev/null 2>&1; then
	echo "Error: tshark not found on PATH (install Wireshark/Tshark)" >&2
	exit 1
fi

PY=python
command -v python >/dev/null 2>&1 || PY=python3

mkdir -p "$(dirname "${OUTPUT}")" || true
MAP="${OUTPUT%.*}.imsi_map.txt"

echo "==> Running anonymiser"
# Build arguments (POSIX-safe; avoid bash arrays)
INCLUDE_ARGS="--include 9 11 12 13 18 21 23"
STRIP_NAS=""
# To enable NAS stripping, uncomment the next line:
# STRIP_NAS="--strip-nas"
# To include a wider set of procedures, you can set INCLUDE_ARGS, e.g.:
# INCLUDE_ARGS="--include 0 1 2 3 4 5 6 9 11 12 13 18 21 23"
"${PY}" anonymise_s1ap.py ${INCLUDE_ARGS} -i "${INPUT}" -o "${OUTPUT}" -m "${MAP}" ${STRIP_NAS}

echo "==> Verifying IMSIs"
before_count=$(tshark -r "${INPUT}" -Y "s1ap && e212.imsi" -T fields -e e212.imsi | wc -l | tr -d ' ')
after_count=$(tshark -r "${OUTPUT}" -Y "s1ap && e212.imsi" -T fields -e e212.imsi | wc -l | tr -d ' ')
echo "IMSIs before: ${before_count}"
echo "IMSIs after:  ${after_count}"
echo "IMSI fields (non-empty occurrences):"
# Show which exact fields contain IMSIs in input/output
imsi_field_counts() {
	local PCAP="$1"
	# Candidate IMSI fields across dissectors; extend as needed
	local FIELDS=( "e212.imsi" "s1ap.iMSI" )
	for f in "${FIELDS[@]}"; do
		# Count non-empty values for the field; suppress errors if field not present
		local c
		c=$(tshark -r "${PCAP}" -Y "s1ap" -T fields -e "${f}" 2>/dev/null | awk 'length($0)>0{n++} END{print n+0}')
		if [ "${c}" -gt 0 ]; then
			printf "  %s: %s\n" "${f}" "${c}"
		fi
	done
}
echo "  Input:"
imsi_field_counts "${INPUT}"
echo "  Output:"
imsi_field_counts "${OUTPUT}"

if [ -n "${STRIP_NAS}" ]; then
	echo "==> Verifying NAS-PDU zeroing (best-effort)"
	# Extract NAS-PDU hex, strip separators, check for any non-zero nibble
	nonzero_nas=$(tshark -r "${OUTPUT}" -Y "s1ap" -T fields -e s1ap.nas_pdu 2>/dev/null \
		| sed 's/[^0-9a-fA-F]//g' | grep -E -m1 '[1-9a-fA-F]' || true)
	if [ -n "${nonzero_nas}" ]; then
		echo "Warning: Non-zero NAS-PDU detected in output (first instance shown):"
		echo "${nonzero_nas}"
	else
		echo "NAS-PDUs appear zeroed or absent."
	fi
fi

echo "==> Procedure code distribution (Input vs Output)"
# Count S1AP procedure codes (numeric) for 0..255 using tshark fields
proc_counts() {
	local PCAP="$1"
	# Try preferred modern field first; fallback to legacy name if it fails
	if tshark -r "${PCAP}" -Y "s1ap" -T fields -e s1ap.procedureCode -E separator=$'\t' -E occurrence=f >/dev/null 2>&1; then
		tshark -r "${PCAP}" -Y "s1ap" -T fields -e s1ap.procedureCode \
			-E separator=$'\t' -E occurrence=f 2>/dev/null
	else
		tshark -r "${PCAP}" -Y "s1ap" -T fields -e s1ap.procedure_code \
			-E separator=$'\t' -E occurrence=f 2>/dev/null
	fi \
	| awk -F '\t' '
	function norm(s) { gsub(/[^0-9]/,"",s); return s }
	{
		c1 = norm($1);
		if (c1 != "") counts[c1]++
	}
	END {
		for (i = 0; i <= 255; i++) {
			n = counts[i] + 0;
			printf("%d\t%d\n", i, n);
		}
	}'
}
tmp_in="$(mktemp)"; tmp_out="$(mktemp)"
proc_counts "${INPUT}" > "${tmp_in}"
proc_counts "${OUTPUT}" > "${tmp_out}"
awk '
BEGIN {
	printf("%-5s\t%10s\t%10s\n","Code","Input","Output")
	maxin = 0
}
FNR==NR {
	# First file: input counts
	inmap[$1] = $2
	code = $1 + 0
	cnt = $2 + 0
	if (cnt > 0 && code > maxin) maxin = code
	next
}
{
	# Second file: output counts
	outmap[$1] = $2
}
END {
	limit = (maxin > 47 ? maxin : 47)
	for (i = 0; i <= limit; i++) {
		ii = (i in inmap ? inmap[i] : 0)
		oo = (i in outmap ? outmap[i] : 0)
		if (ii > 0 || oo > 0) {
			printf("%-5d\t%10d\t%10d\n", i, ii, oo)
		}
	}
}' "${tmp_in}" "${tmp_out}"
rm -f "${tmp_in}" "${tmp_out}"

# Derive anonymised IMSI prefix from map or default
anon_prefix="99999"
if [ -s "${MAP}" ]; then
	first_fake=$(awk -F'->' 'NF==2{gsub(/^ *| *$/,"",$2); print $2; exit}' "${MAP}" || true)
	if [ -n "${first_fake}" ]; then
		anon_prefix="${first_fake:0:5}"
	fi
fi

# Collect input and output IMSI sets
in_imsis=$(tshark -r "${INPUT}" -Y "s1ap && e212.imsi" -T fields -e e212.imsi 2>/dev/null | sort -u)
out_imsis=$(tshark -r "${OUTPUT}" -Y "s1ap && e212.imsi" -T fields -e e212.imsi 2>/dev/null | sort -u)

# Decide verification depending on NAS handling flags
if [ -n "${STRIP_NAS}" ]; then
	if [ "${after_count}" -gt 0 ]; then
		echo "Sample frames with IMSIs in output:"
		# Try e212.imsi first
		samples_e212=$(tshark -r "${OUTPUT}" -Y "s1ap && e212.imsi" -T fields -e frame.number -e e212.imsi 2>/dev/null | head -n 20 || true)
		if [ -n "${samples_e212}" ]; then
			echo "  Using e212.imsi (frame.number  IMSI):"
			echo "${samples_e212}" | sed 's/\t/    /g'
		fi
		# Fallback to possible S1AP IMSI field variant
		samples_s1ap=$(tshark -r "${OUTPUT}" -Y "s1ap && s1ap.iMSI" -T fields -e frame.number -e s1ap.iMSI 2>/dev/null | head -n 20 || true)
		if [ -n "${samples_s1ap}" ]; then
			echo "  Using s1ap.iMSI (frame.number  IMSI):"
			echo "${samples_s1ap}" | sed 's/\t/    /g'
		fi
		echo "Verification FAILED: IMSIs still present in output while --strip-nas is enabled." >&2
		exit 3
	fi
else
	# Anonymisation expected: ensure output IMSIs are anonymised (match prefix) and none equal input IMSIs
	bad_any=0
	for im in ${out_imsis}; do
		case "${im}" in
			${anon_prefix}*) : ;;
			*) bad_any=1 ;;
		esac
		for orig in ${in_imsis}; do
			if [ "${im}" = "${orig}" ]; then bad_any=1; fi
		done
	done
	if [ "${bad_any}" -ne 0 ]; then
		echo "Sample frames with non-anonymised IMSIs in output:"
		samples_e212=$(tshark -r "${OUTPUT}" -Y "s1ap && e212.imsi && !(e212.imsi matches \"^${anon_prefix}.*\")" -T fields -e frame.number -e e212.imsi 2>/dev/null | head -n 20 || true)
		if [ -n "${samples_e212}" ]; then
			echo "  Using e212.imsi (frame.number  IMSI):"
			echo "${samples_e212}" | sed 's/\t/    /g'
		fi
		echo "Verification FAILED: Found IMSIs not matching anonymised prefix ${anon_prefix} or equal to originals." >&2
		exit 3
	fi
fi

echo "Verification PASSED."
echo "Output: ${OUTPUT}"
echo "IMSI map: ${MAP}"


