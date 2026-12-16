"""NetPAC without the web interface: configuration, database and the logic the background services share.

core:     configuration, logging, database, encryption, audit log — no Flask
services: jobs, queue, executor, schedules, notifications, NetBox, … — no Flask

The web interface (netpac.py) and the services netpac-executor and netpac-scheduler build on this package.
"""
