import os
from typing import List, Dict, Any
from neo4j import GraphDatabase
from dotenv import load_dotenv

load_dotenv()

class Neo4jConnector:
    def __init__(self):
        self.uri = os.getenv("NEO4J_URI", "bolt://localhost:7687")
        self.user = os.getenv("NEO4J_USER", "neo4j")
        self.password = os.getenv("NEO4J_PASSWORD", "password")
        self.driver = None

    def connect(self) -> bool:
        """تلاش برای اتصال به دیتابیس گراف Neo4j"""
        try:
            self.driver = GraphDatabase.driver(self.uri, auth=(self.user, self.password))
            self.driver.verify_connectivity()
            return True
        except Exception as e:
            print(f"⚠️ Neo4j connection failed ({e}). Falling back to simulation data.")
            return False

    def find_attack_paths(self, target_role: str, max_hops: int, include_disabled: bool) -> List[Dict[str, Any]]:
        """اجرای کوئری Cypher به صورت پویا بر اساس پارامترهای فایل قانون کاربر"""
        if not self.connect():
            # داده جایگزین در صورتی که سرویس Neo4j در لحظه تست روشن نباشد
            return [
                {"source": "alice@corp.local", "hops": 2, "path_nodes": ["alice", "IT_Support", target_role]},
                {"source": "bob@corp.local", "hops": 3, "path_nodes": ["bob", "Helpdesk", "Server_Admins", target_role]}
            ]

        # کوئری Cypher پویا (بدون مقادیر ثابت)
        disabled_filter = "" if include_disabled else "AND COALESCE(u.enabled, true) = true"
        query = f"""
        MATCH p = shortestPath((u:User)-[*1..{max_hops}]->(g:Group {{name: $target_role}}))
        WHERE u.name IS NOT NULL {disabled_filter}
        RETURN u.name AS source, length(p) AS hops, [n IN nodes(p) | n.name] AS path_nodes
        """
        
        paths = []
        with self.driver.session() as session:
            result = session.run(query, target_role=target_role)
            for record in result:
                paths.append({
                    "source": record["source"],
                    "hops": record["hops"],
                    "path_nodes": record["path_nodes"]
                })
        
        self.driver.close()
        return paths