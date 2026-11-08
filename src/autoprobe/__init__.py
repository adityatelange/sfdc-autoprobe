"""sfdc-autoprobe - standalone unauthenticated Salesforce surface mapper."""
from .client import Fetcher, PrefixInfo, Verdict, MethodInfo, Run
from .outputs import build_graph, write_outputs

__version__ = "0.1.0.dev0"

__all__ = ["Fetcher", "PrefixInfo", "Verdict", "MethodInfo", "Run",
           "build_graph", "write_outputs", "__version__"]
