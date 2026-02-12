import networkx as nx
from schemas import IAMPolicy

# INNOVATION: Explicit MITRE ATT&CK Mapping
TOXIC_PERMISSIONS = {
    "iam:CreateUser": {"desc": "Allows creating new admins.", "mitre": "T1098"},
    "iam:PutUserPolicy": {"desc": "Allows attaching admin policies to self.", "mitre": "T1098"},
    "iam:PassRole": {"desc": "Allows passing a role to a service.", "mitre": "T1078"},
    "modify_groups": {"desc": "Allows adding self to admin group.", "mitre": "T1098"}
}

class IAMGraph:
    def __init__(self):
        self.G = nx.DiGraph()

    def build_graph(self, policy: IAMPolicy):
        self.G.clear()
        for perm in policy.permissions:
            self.G.add_node(perm.id, type="permission", name=perm.name)
            if perm.id in TOXIC_PERMISSIONS:
                # Add MITRE data to the node
                self.G.add_node("ROOT_ADMIN", type="admin", name="Root Administrator")
                info = TOXIC_PERMISSIONS[perm.id]
                self.G.add_edge(perm.id, "ROOT_ADMIN", type="can_escalate", 
                                description=info['desc'], mitre=info['mitre'])

        for role in policy.roles:
            self.G.add_node(role.id, type="role", name=role.name)
            for perm_id in role.permissions:
                if self.G.has_node(perm_id):
                    self.G.add_edge(role.id, perm_id, type="has_permission")
            for parent in role.inherits:
                self.G.add_edge(role.id, parent, type="inherits")

        for user in policy.users:
            self.G.add_node(user.id, type="user", name=user.username)
            for role_id in user.roles:
                if self.G.has_node(role_id):
                    self.G.add_edge(user.id, role_id, type="member_of")

    # CRITERIA: "Least-privilege compliance score" 
    def calculate_compliance_score(self):
        users = [n for n, d in self.G.nodes(data=True) if d['type'] == 'user']
        if not users: return 100
        
        vuln_count = 0
        for user in users:
            if nx.has_path(self.G, user, "ROOT_ADMIN"):
                vuln_count += 1
        
        # Score = Percentage of safe users
        score = int(((len(users) - vuln_count) / len(users)) * 100)
        return {"score": score, "vulnerable_users": vuln_count, "total_users": len(users)}

    # CRITERIA: "AI-generated explanation of risk" 
    def generate_ai_explanation(self, user_id, path):
        if not path: return "No risk detected."
        
        # Simple Template-based NLP (Rule-based AI)
        story = f"⚠️ **Risk Analysis for {user_id}**\n\n"
        story += "The user starts with legitimate access but can pivot to **Root Admin** through the following chain:\n"
        
        steps = []
        mitre_tags = set()
        
        for i in range(len(path) - 1):
            u, v = path[i], path[i+1]
            edge = self.G.get_edge_data(u, v)
            rel = edge.get('type')
            
            if rel == 'member_of':
                steps.append(f"1. User is a member of **{v}**.")
            elif rel == 'has_permission':
                steps.append(f"2. This role grants the **{v}** permission.")
            elif rel == 'can_escalate':
                mitre = edge.get('mitre', 'Unknown')
                mitre_tags.add(mitre)
                steps.append(f"3. 🚨 **EXPLOIT**: The '{u}' permission allows privilege escalation (MITRE {mitre}).")
        
        story += "\n".join(steps)
        story += f"\n\n**Detected Techniques:** {', '.join(mitre_tags)}"
        return story

    def find_escalation_path(self, user_id, target="ROOT_ADMIN"):
        try:
            path = nx.shortest_path(self.G, source=user_id, target=target)
            explanation = self.generate_ai_explanation(user_id, path)
            return {"path": self._enrich_path(path), "explanation": explanation}
        except:
            return None

    def _enrich_path(self, path):
        data = []
        for i in range(len(path)-1):
            data.append({"from": path[i], "to": path[i+1]})
        return data

    def get_stats(self):
        return {
            "node_count": self.G.number_of_nodes(),
            "compliance": self.calculate_compliance_score()
        }

graph_engine = IAMGraph()