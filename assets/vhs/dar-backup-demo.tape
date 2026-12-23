Output dar-backup-demo.mp4

Set FontSize 16
Set Width 1300
Set Height 680
Set Framerate 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

# Set up the virtual environment and clean prompt off-camera
Hide
Type "reset"
Enter
Type "export PS1='$ '"
Enter
Type "rm -rf /tmp/dar-backup*"
Enter
Type "rm -fr /tmp/venv-dar-backup"
Enter
Type "python3 -m venv /tmp/venv-dar-backup"
Enter
Type "source /tmp/venv-dar-backup/bin/activate"
Enter
Type "pip install --quiet dar-backup"
Enter
Type "clear"
Enter
Show

# 1. Install the temporary demo environment under /tmp
Type "# 1. Create a temporary demo environment"
Enter
Type "demo --install"
Enter
Sleep 2s

# 2. Point dar-backup to the demo configuration file
Type "# 2. Set the demo configuration path"
Enter
Type "export DAR_BACKUP_CONFIG_FILE=/tmp/dar-backup-conf/dar-backup.conf"
Enter
Sleep 1.5s

# 3. Initialize the dar_manager catalog database
Type "# 3. Initialize the archive catalog"
Enter
Type "manager --create-db"
Enter
Sleep 2s

# 4. Run a full backup with verification and PAR2 redundancy
Type "# 4. Run a full backup with verification & PAR2"
Enter
Type "dar-backup --full-backup  --verbose  --log-stdout"
Enter
Sleep 3s

# 5. List archives
Type "# 5. List archives (only 1 FULL demo archive)"
Enter
Type "dar-backup --list"
Enter
Sleep 3s

# 6. List contents of FULL backup of `demo` backup-definition
Type "# 6. List contents of FULL backup of `demo` backup-definition"
Enter
Type "dar-backup --list-contents demo_FULL_$(date '+%Y-%m-%d')"
Enter
Sleep 3s


Hide
Type "rm -fr /tmp/dar-backup-data-dirs/restore/*"
Enter
Show

# 7. Show there are no files in the restore dir/
Type "# 7. Show there are no files in the restore dir/"
Enter
Type "find /tmp/dar-backup-data-dirs/restore/"
Enter
Sleep 2s

# 8. Restore the FULL backup to the restore-dir/
Type "# 8. Restore the FULL backup to the restore dir/"
Enter
Type "dar-backup --restore demo_FULL_$(date '+%F')"
Enter
Sleep 2s

# 9. Show the restored files
Type "# 9. Show the restored files"
Enter
Type "find /tmp/dar-backup-data-dirs/restore/"
Enter
Sleep 2s
