import os
# Folder where the file is existed 
BASE_DIR = os.path.abspath(os.path.dirname(__file__))

DATABASE_PATH = os.path.join(BASE_DIR, "database", "sentra.db")
SCHEMA_PATH =os.path.join(BASE_DIR, "database", "schema.sql")
