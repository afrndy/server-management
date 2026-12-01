@echo off
echo Starting MySQL / MariaDB Server on port 3306...
:: Listen on this machine only: the database holds the encrypted server credentials.
"D:\mariadb\bin\mysqld.exe" --datadir="D:\mariadb\data" --bind-address=127.0.0.1 --console
