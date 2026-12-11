# sym uninstall — unload the symrdma module; --purge also clears the install
# products under $SYM_HOME. Sourced by base/sym with "$@" still set.

PURGE=0
while [ "$#" -gt 0 ]; do
	case $1 in
		--purge)   PURGE=1 ;;
		--dry-run) SYM_DRY_RUN=1 ;;
		*) log_fail "uninstall" "unknown argument: $1" "usage: sym uninstall [--purge] [--dry-run]" ;;
	esac
	shift
done

# a test face must go before the module it collaborates with
if is_loaded symrdma_test; then
	if [ "$SYM_DRY_RUN" = 1 ]; then
		dry_print "uninstall" "$SUDO rmmod symrdma_test"
		log_msg "uninstall" "would unload symrdma_test"
	else
		require_privilege "uninstall"
		if ! $SUDO rmmod symrdma_test 2>/dev/null; then
			module_holders symrdma_test "uninstall"
			log_fail "uninstall" "symrdma_test is in use" \
				"close /dev/symrdma_test holders, then rerun sym uninstall"
		fi
		log_msg "uninstall" "symrdma_test unloaded"
	fi
fi

if is_loaded; then
	if [ "$SYM_DRY_RUN" = 1 ]; then
		dry_print "uninstall" "$SUDO rmmod symrdma"
		log_msg "uninstall" "would unload symrdma"
	else
		require_privilege "uninstall"
		if ! $SUDO rmmod symrdma 2>/dev/null; then
			module_holders symrdma "uninstall"
			log_fail "uninstall" "symrdma is in use" \
				"stop the holders above (or close the MRs), then rerun sym uninstall"
		fi
		is_loaded && log_fail "uninstall" "symrdma still loaded after rmmod" "check dmesg"
		log_msg "uninstall" "symrdma unloaded"
	fi
else
	log_msg "uninstall" "symrdma is not loaded (nothing to unload)"
fi

# Remove the package-owned policy. The running driver retains its boot-time
# settings until the mlx5 stack is reloaded.
if [ -e "$MLX5_PARAMS_CONF" ]; then
	if [ "$SYM_DRY_RUN" = 1 ]; then
		dry_print "uninstall" "$SUDO rm -f $MLX5_PARAMS_CONF"
		dry_print "uninstall" "$SUDO update-initramfs -u -k $(uname -r)"
	else
		require_privilege "uninstall"
		command -v update-initramfs >/dev/null ||
			log_fail "uninstall" "update-initramfs unavailable" "install initramfs-tools"
		backup=$($SUDO mktemp "$MLX5_PARAMS_CONF.XXXXXX") ||
			log_fail "uninstall" "cannot stage modprobe policy removal" "check permissions"
		if ! $SUDO mv -f "$MLX5_PARAMS_CONF" "$backup"; then
			$SUDO rm -f "$backup"
			log_fail "uninstall" "could not remove $MLX5_PARAMS_CONF" "check permissions"
		fi
		if ! $SUDO update-initramfs -u -k "$(uname -r)"; then
			$SUDO mv -f "$backup" "$MLX5_PARAMS_CONF" ||
				log_fail "uninstall" "initramfs update failed and policy remains at $backup" "restore the policy file before retrying"
			log_fail "uninstall" "initramfs update failed; restored the modprobe policy" "check initramfs-tools and retry"
		fi
		$SUDO rm -f "$backup"
		log_msg "uninstall" "removed $MLX5_PARAMS_CONF; active driver parameters reset on driver reload"
	fi
fi

if [ "$PURGE" = 1 ]; then
	for f in "$SYM_HOME/install.state" "$SYM_HOME/sym.env"; do
		[ -e "$f" ] || continue
		if [ "$SYM_DRY_RUN" = 1 ]; then
			dry_print "uninstall" "rm $f"
		else
			rm -f "$f"
			log_msg "uninstall" "removed $f"
		fi
	done
	if [ "$SYM_DRY_RUN" != 1 ] && [ -d "$SYM_HOME" ] && [ -z "$(ls -A "$SYM_HOME" 2>/dev/null)" ]; then
		rmdir "$SYM_HOME" 2>/dev/null && log_msg "uninstall" "removed empty $SYM_HOME"
	fi
fi
log_msg "uninstall" "done"
