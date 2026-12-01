import os
import sys

# The node and client live in sibling folders, so add both to the import path.
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'medchain_node'))
sys.path.insert(0, os.path.join(ROOT, 'medchain_client'))