Output dar-backup-demo.mp4

Set FontSize 16
Set Width 1300
Set Height 680
Set Framerate 24
Set Padding 20
Set WindowBar Colorful 
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

# Set up the virtual environment and clean prompt off-camera
Hide
Type "reset"
Enter
Type "export PS1='==> '"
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
Sleep 500ms
Type "demo --install"
Enter
Wait+Screen /==>/
Sleep 2.5s

# 2. Point dar-backup to the demo configuration file
Type "# 2. Set the demo configuration path"
Enter
Sleep 500ms
Type "export DAR_BACKUP_CONFIG_FILE=/tmp/dar-backup-conf/dar-backup.conf"
Enter
Wait+Screen /==>/
Sleep 2.5s

# 3. Initialize the dar_manager catalog database
Type "# 3. Initialize the archive catalog"
Enter
Sleep 500ms
Type "manager --create-db"
Enter
Wait+Screen /==>/
Sleep 2.5s

# 4. Run a full backup with verification and PAR2 redundancy
Type "# 4. Run a full backup with verification & PAR2"
Enter
Sleep 500ms
Type "dar-backup --full-backup  --verbose  --log-stdout"
Enter
Wait+Screen /==>/
Sleep 2.5s

# 5. List archives
Type "# 5. List archives (only 1 FULL demo archive)"
Enter
Sleep 500ms
Type "dar-backup --list"
Enter
Wait+Screen /==>/
Sleep 2.5s

# 6. List contents of FULL backup of `demo` backup-definition
Type "# 6. List contents of FULL backup of `demo` backup-definition"
Enter
Sleep 500ms
Type "dar-backup --list-contents demo_FULL_$(date '+%Y-%m-%d')"
Enter
Wait+Screen /==>/
Sleep 2.5s


Hide
Type "rm -fr /tmp/dar-backup-data-dirs/restore/*"
Enter
Show

# 7. Show there are no files in the restore dir/
Type "# 7. Show there are no files in the restore dir/"
Enter
Sleep 500ms
Type "find /tmp/dar-backup-data-dirs/restore/"
Enter
Wait+Screen /==>/
Sleep 2.5s

# 8. Restore the FULL backup to the restore-dir/
Type "# 8. Restore the FULL backup to the restore dir/"
Enter
Sleep 500ms
Type "dar-backup --restore demo_FULL_$(date '+%F')"
Enter
Wait+Screen /==>/
Sleep 2.4s

# 9. Show the restored files
Type "# 9. Show the restored files"
Enter
Sleep 500ms
Type "find /tmp/dar-backup-data-dirs/restore/"
Enter
Wait+Screen /==>/
Sleep 5s
