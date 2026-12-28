#!/bin/sh

# Color output is disabled when stdout is not a terminal or NO_COLOR is set, so a
# captured log holds no escape sequences.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
	RED=$(printf '\033[31m')
	GREEN=$(printf '\033[32m')
	YELLOW=$(printf '\033[33m')
	CYAN=$(printf '\033[36m')
	NC=$(printf '\033[0m')
else
	RED=
	GREEN=
	YELLOW=
	CYAN=
	NC=
fi

say_info() { printf '%s%s%s\n' "$CYAN" "$*" "$NC"; }
say_ok() { printf '%s%s%s\n' "$GREEN" "$*" "$NC"; }
say_skip() { printf '%s%s%s\n' "$YELLOW" "$*" "$NC"; }
say_error() { printf '%s%s%s\n' "$RED" "$*" "$NC"; }

# Join the non-empty lines of a file with spaces using shell built-ins, so the
# log line does not depend on an external tool being executable.
joined_lines() {
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		printf '%s ' "$line"
	done <"$1"
}

FAILED_CASES=0
FAILED_LABELS=
BATCH_RAN=0

# Record one failed case so the final summary can repeat its label.
note_failure() {
	FAILED_CASES=$((FAILED_CASES + 1))
	if [ -z "$FAILED_LABELS" ]; then
		FAILED_LABELS=$1
	else
		FAILED_LABELS="$FAILED_LABELS
$1"
	fi
}

# Run one regression case, report its return value, and count the failures so
# the final summary and the script exit status reflect them.
run_case() {
	case_label=$1
	shift
	"$@"
	case_rc=$?
	if [ "$case_rc" -eq 0 ]; then
		say_ok "${case_label} ret-val=${case_rc}"
	elif [ "$case_rc" -eq 77 ]; then
		say_skip "${case_label} skipped (resource limitation)"
	elif [ "$case_rc" -eq 126 ]; then
		say_error "${case_label} ret-val=${case_rc} (cannot execute; check ELF architecture)"
		note_failure "${case_label}"
	else
		say_error "${case_label} ret-val=${case_rc}"
		note_failure "${case_label}"
	fi
	return "$case_rc"
}

usage() {
	cat <<EOF
usage: $0 [--start-from-stage=<stage>] [--only-stage=<stage>] [--list]

Stages, in order:
    0 batch-first    submit a batch before any enclave exists
    1 sequential     one hart loads every payload under fn_apps
    2 concurrent     several harts enter their own enclaves concurrently
    3 multi-payload  one enclave runs several payloads as processes
    4 batch-enclaves one submission creates one enclave per payload

--start-from-stage runs that stage and every stage after it.
--only-stage runs exactly one stage and takes precedence.
Without options the run starts at stage 1; stage 0 is opt-in.
--list prints the stages and exits.
EOF
}

list_stages() {
	cat <<EOF
0 batch-first
1 sequential
2 concurrent
3 multi-payload
4 batch-enclaves
EOF
}

# Map a stage name or number to its number; print nothing and fail otherwise.
stage_number() {
	case "$1" in
	0 | batch-first) printf '0\n' ;;
	1 | sequential) printf '1\n' ;;
	2 | concurrent) printf '2\n' ;;
	3 | multi-payload) printf '3\n' ;;
	4 | batch-enclaves) printf '4\n' ;;
	*) return 1 ;;
	esac
}

START_STAGE=1
ONLY_STAGE=

while [ $# -gt 0 ]; do
	case "$1" in
	--start-from-stage=*)
		START_STAGE=$(stage_number "${1#*=}") || {
			say_error "unknown stage: ${1#*=}"
			usage >&2
			exit 2
		}
		;;
	--start-from-stage)
		if [ $# -lt 2 ]; then
			say_error "--start-from-stage requires a stage"
			exit 2
		fi
		START_STAGE=$(stage_number "$2") || {
			say_error "unknown stage: $2"
			usage >&2
			exit 2
		}
		shift
		;;
	--only-stage=*)
		ONLY_STAGE=$(stage_number "${1#*=}") || {
			say_error "unknown stage: ${1#*=}"
			usage >&2
			exit 2
		}
		;;
	--only-stage)
		if [ $# -lt 2 ]; then
			say_error "--only-stage requires a stage"
			exit 2
		fi
		ONLY_STAGE=$(stage_number "$2") || {
			say_error "unknown stage: $2"
			usage >&2
			exit 2
		}
		shift
		;;
	--list)
		list_stages
		exit 0
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		say_error "unknown argument: $1"
		usage >&2
		exit 2
		;;
	esac
	shift
done

arch=$(uname -m 2>/dev/null)
if [ "$arch" != "riscv64" ]; then
	say_error "regress.sh must run inside the RISC-V guest (uname -m=${arch:-unknown})"
	exit 2
fi

stage_enabled() {
	if [ -n "$ONLY_STAGE" ]; then
		[ "$ONLY_STAGE" -eq "$1" ]
	else
		[ "$START_STAGE" -le "$1" ]
	fi
}

# Print one /eval/fn_apps payload argument per line of the random item list.
# Prints nothing when the list is absent.
random_batch_args() {
	items=$1
	[ -f "$items" ] || return 0
	while IFS= read -r name; do
		[ -n "$name" ] || continue
		printf ' /eval/fn_apps/%s@%s' "$name" "$name"
	done <"$items"
}

# Run every hart count for one batch size. The caller sets BE, BE_PAYLOAD and
# online_harts before using this function. When the build generated a batch
# item list, the members cycle the fn_apps payloads in it; otherwise one payload
# is repeated.
run_batch_group() {
	size=$1
	repeat=$2
	expect_reject=$3
	manifest=$BASIC_DIR/tee_batch_enclaves_${size}.manifest
	payload_args=$BE_PAYLOAD
	batch_items=$BASIC_DIR/tee_batch_enclaves_${size}.items
	if [ -f "$batch_items" ]; then
		payload_args=$(random_batch_args "$batch_items")
		[ -n "$payload_args" ] || payload_args=$BE_PAYLOAD
		say_info "Regress batch-enclaves-${size} items: $(joined_lines "$batch_items")"
	fi
	for harts in 1 2 4; do
		label="Regress batch-enclaves-${size}-h${harts}"
		if [ "$harts" -gt "$online_harts" ]; then
			say_skip "${label} skipped: ${online_harts} online hart(s)"
			continue
		fi
		if [ "$expect_reject" -eq 1 ]; then
			run_case "$label" "$BE" --repeat "$repeat" --expect-reject \
				--harts "$harts" "$manifest" $payload_args
		else
			run_case "$label" "$BE" --repeat "$repeat" --harts "$harts" \
				"$manifest" $payload_args
		fi
		if [ $? -ne 77 ]; then
			BATCH_RAN=$((BATCH_RAN + 1))
		fi
	done
}

say_info "Regress init starting"
# This script is the kernel init, so nothing mounts /etc/fstab on its behalf;
# without this /proc and /dev stay empty, and both counting the online harts and
# creating the /dev/tee_enclave node fail. Mounting devtmpfs replaces /dev, so
# create the /dev/pts mount point after it is mounted.
mount_if_absent() {
	if [ -r /proc/mounts ] && grep -qs " $3 " /proc/mounts; then
		return 0
	fi
	mkdir -p "$3"
	mount -t "$1" "$2" "$3"
}
mount_if_absent proc proc /proc
mount_if_absent sysfs sysfs /sys
mount_if_absent devtmpfs devtmpfs /dev
mkdir -p /dev/pts
mount_if_absent devpts devpts /dev/pts
# The init script may run more than once in the same boot. Only load the driver
# when neither its device node nor its sysfs entry exists, so a second run does
# not report EEXIST.
if [ ! -e /dev/tee_enclave ] && [ ! -d /sys/module/tee_enclave_drv ]; then
	/sbin/insmod /eval/tee_enclave_drv.ko 2>&1
fi

BASIC_DIR=/eval/basic-test

# The module directory is passed to the sequential tool when the build installed
# modules. Payloads that request a module are served from it while the
# regression keeps resuming the enclave.
if [ -d /modules ]; then
	MODULES_ARG=/modules
else
	MODULES_ARG=
fi

if stage_enabled 0; then
	# Stage 0: submit a batch before any enclave exists. The first CREATE
	# initializes the memory pool; a manifest copied into the pool before that
	# initialization would be erased by it.
	BE=$BASIC_DIR/tee_batch_enclaves
	BE_PAYLOAD=$BASIC_DIR/multi_payload
	BE_MANIFEST=$BASIC_DIR/tee_batch_enclaves_3.manifest
	BE_PAYLOAD_ARGS=$BE_PAYLOAD
	if [ -f "$BASIC_DIR/tee_batch_enclaves_3.items" ]; then
		BE_PAYLOAD_ARGS=$(random_batch_args \
			"$BASIC_DIR/tee_batch_enclaves_3.items")
		[ -n "$BE_PAYLOAD_ARGS" ] || BE_PAYLOAD_ARGS=$BE_PAYLOAD
		say_info "Regress batch-first items: $(joined_lines "$BASIC_DIR/tee_batch_enclaves_3.items")"
	fi
	if [ -x "$BE" ] && [ -f "$BE_MANIFEST" ]; then
		run_case "Regress batch-first" "$BE" --label batch-first \
			--repeat 3 --harts 1 "$BE_MANIFEST" $BE_PAYLOAD_ARGS
	else
		say_skip "Regress batch-first skipped: $BE or its manifest not found"
	fi
fi

if stage_enabled 1; then
	# Stage 1: one hart loads every payload under fn_apps, one enclave at a time.
	if [ -n "$MODULES_ARG" ]; then
		run_case "Sequential test" "$BASIC_DIR/tee_ecall_regress" --quiet \
			/eval/fn_apps "$MODULES_ARG"
	else
		run_case "Sequential test" "$BASIC_DIR/tee_ecall_regress" --quiet \
			/eval/fn_apps
	fi
fi

if stage_enabled 2; then
	# Stage 2: several harts enter their own enclaves concurrently and run the
	# same payload. orbit is chosen because it exits by itself with argc = 0
	# and stays within the regression's time budget.
	CONC_PAYLOAD=/eval/fn_apps/orbit

	# One child per online hart, capped at 4.
	harts=$(grep -c ^processor /proc/cpuinfo 2>/dev/null)
	case "$harts" in
	'' | *[!0-9]*)
		harts=1
		;;
	esac

	if [ "$harts" -gt 4 ]; then
		harts=4
	fi

	if [ ! -f "$CONC_PAYLOAD" ]; then
		say_skip "Regress concurrent skipped: $CONC_PAYLOAD not found"
	elif [ "$harts" -lt 2 ]; then
		# Two harts at least are required for the requests to overlap; on one
		# hart they can only run serially, which concurrent-two-harts rejects
		# by design.
		say_skip "Regress concurrent skipped: $harts online hart(s)"
	else
		say_info "Regress concurrent starting (procs=$harts)"
		run_case "Regress concurrent" "$BASIC_DIR/tee_concurrent" \
			"$CONC_PAYLOAD" "$harts"
	fi
fi

if stage_enabled 3; then
	# Stage 3: multi-payload enclave — one signed manifest, several payloads,
	# each becoming a process inside the single enclave. This is not the enclave
	# batch of stage 4. When the image build produced the random manifest, its
	# items are the fn_apps payloads selected at build time; otherwise the fixed
	# hello/multi set is used. The second run tampers one payload in memory and
	# expects the whole load to be cancelled, with the slot and partitions
	# returned afterwards.
	MULTI_RANDOM_MANIFEST=$BASIC_DIR/tee_multi_payload.random.manifest
	MULTI_RANDOM_ITEMS=$BASIC_DIR/tee_multi_payload.random.items
	if [ -x "$BASIC_DIR/tee_multi_payload" ] &&
		[ -f "$MULTI_RANDOM_MANIFEST" ] && [ -f "$MULTI_RANDOM_ITEMS" ]; then
		MULTI_ARGS=
		while IFS= read -r name; do
			[ -n "$name" ] || continue
			MULTI_ARGS="$MULTI_ARGS /eval/fn_apps/$name@regress_arg"
		done <"$MULTI_RANDOM_ITEMS"
		say_info "Regress multi-payload starting (random items: $(joined_lines "$MULTI_RANDOM_ITEMS"))"
		run_case "Regress multi-payload" "$BASIC_DIR/tee_multi_payload" --quiet \
			"$MULTI_RANDOM_MANIFEST" $MULTI_ARGS
		say_ok "Regress multi-payload completed"

		say_info "Regress multi-payload rejection starting"
		run_case "Regress multi-payload-reject" "$BASIC_DIR/tee_multi_payload" \
			--quiet --expect-fail --tamper 0 "$MULTI_RANDOM_MANIFEST" $MULTI_ARGS
	elif [ -x "$BASIC_DIR/tee_multi_payload" ] && [ -f "$BASIC_DIR/tee_multi_payload.manifest" ]; then
		say_info "Regress multi-payload starting"
		run_case "Regress multi-payload" "$BASIC_DIR/tee_multi_payload" --quiet \
			"$BASIC_DIR/tee_multi_payload.manifest" \
			"$BASIC_DIR/hello_payload" \
			"$BASIC_DIR/multi_payload@one" \
			"$BASIC_DIR/multi_payload@two"
		say_ok "Regress multi-payload completed"

		say_info "Regress multi-payload rejection starting"
		run_case "Regress multi-payload-reject" "$BASIC_DIR/tee_multi_payload" \
			--quiet --expect-fail --tamper 0 \
			"$BASIC_DIR/tee_multi_payload.manifest" \
			"$BASIC_DIR/hello_payload" \
			"$BASIC_DIR/multi_payload@one" \
			"$BASIC_DIR/multi_payload@two"
	else
		say_skip "Regress multi-payload skipped: $BASIC_DIR/tee_multi_payload or its manifest not found"
	fi
fi

if stage_enabled 4; then
	# Stage 4: batch of enclaves — one submission creates one enclave per
	# payload. Sizes 3, 10, 100 and 500 run; 1000 exceeds the pool and must be
	# rejected atomically. Hart counts above the online count are skipped, so a
	# 3-hart image does not report the 4-hart groups as functional failures.
	BE=$BASIC_DIR/tee_batch_enclaves
	BE_PAYLOAD=$BASIC_DIR/multi_payload
	online_harts=$(grep -c ^processor /proc/cpuinfo 2>/dev/null)
	case "$online_harts" in
	'' | *[!0-9]*)
		online_harts=1
		;;
	esac

	if [ -x "$BE" ] && [ -f "$BASIC_DIR/tee_batch_enclaves_3.manifest" ]; then
		say_info "Regress batch-enclaves starting"
		run_batch_group 3 3 0
		run_batch_group 10 10 0
		run_batch_group 100 100 0
		run_batch_group 500 500 0
		run_batch_group 1000 1000 1
		BLOCKING_MANIFEST=$BASIC_DIR/tee_batch_enclaves_blocking.manifest
		BLOCKING_PAYLOAD=$BASIC_DIR/blocking_payload
		if [ -x "$BE" ] && [ -f "$BLOCKING_MANIFEST" ] &&
			[ -x "$BLOCKING_PAYLOAD" ]; then
			say_info "Regress batch-enclaves-blocking starting"
			run_case "Regress batch-enclaves-blocking-h1" "$BE" \
				--label batch-blocking --repeat 1 --harts 1 --expect-fail \
				"$BLOCKING_MANIFEST" "$BLOCKING_PAYLOAD"
		else
			say_skip "Regress batch-enclaves-blocking skipped: manifest or payload not found"
		fi
		if [ "$BATCH_RAN" -eq 0 ]; then
			say_error "Regress batch-enclaves ran no functional case: all groups were skipped"
			note_failure "Regress batch-enclaves (all groups skipped)"
		fi
		say_ok "Regress batch-enclaves completed"
	else
		say_skip "Regress batch-enclaves skipped: $BE or its manifests not found"
	fi
fi

if [ -n "$ONLY_STAGE" ]; then
	scope="stage $ONLY_STAGE"
else
	scope="stages $START_STAGE-4"
fi
if [ "$FAILED_CASES" -eq 0 ]; then
	say_ok "Regress summary: PASSED (${scope})"
	exit 0
fi
say_error "Regress summary: FAILED (${FAILED_CASES} case(s), ${scope})"
printf '%s\n' "$FAILED_LABELS" | while IFS= read -r failed_label; do
	say_error "  failed case: ${failed_label}"
done
exit 1
