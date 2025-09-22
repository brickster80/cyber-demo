import streamlit as st
import json
import time
import pandas as pd
from datetime import datetime
from openai import OpenAI
import re

# Page configuration
st.set_page_config(
    page_title="Databricks Threat Hunting AI",
    page_icon="🎯",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        color: #ff6b35;
        text-align: center;
        margin-bottom: 2rem;
        background: linear-gradient(90deg, #ff6b35, #f7931e);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    
    .databricks-card {
        background: linear-gradient(135deg, #ff6b35, #f7931e);
        color: white;
        padding: 1.5rem;
        border-radius: 12px;
        margin: 1rem 0;
        box-shadow: 0 4px 15px rgba(255, 107, 53, 0.3);
    }
    
    .response-card {
        background-color: #f8f9fa;
        border-left: 5px solid #ff6b35;
        padding: 1.5rem;
        margin: 1rem 0;
        border-radius: 8px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.1);
    }
    
    .metric-container {
        background: white;
        padding: 1rem;
        border-radius: 8px;
        border: 1px solid #e9ecef;
        text-align: center;
        box-shadow: 0 2px 4px rgba(0,0,0,0.05);
    }
    
    .api-status {
        padding: 0.5rem 1rem;
        border-radius: 20px;
        font-size: 0.875rem;
        font-weight: 600;
        margin: 0.5rem 0;
    }
    
    .status-connected {
        background-color: #d4edda;
        color: #155724;
        border: 1px solid #c3e6cb;
    }
    
    .status-error {
        background-color: #f8d7da;
        color: #721c24;
        border: 1px solid #f5c6cb;
    }
    
    .query-input {
        background-color: #f8f9fa;
        border: 2px solid #ff6b35;
        border-radius: 8px;
        padding: 1rem;
        font-family: 'Monaco', monospace;
    }
    
    .stButton > button {
        background: linear-gradient(135deg, #ff6b35, #f7931e);
        color: white;
        border: none;
        padding: 0.75rem 2rem;
        border-radius: 8px;
        font-size: 1.1rem;
        font-weight: bold;
        transition: all 0.3s;
        box-shadow: 0 4px 15px rgba(255, 107, 53, 0.3);
    }
    
    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 6px 20px rgba(255, 107, 53, 0.4);
    }
</style>
""", unsafe_allow_html=True)

# Configuration
DATABRICKS_TOKEN = os.getenv('DATABRICKS_TOKEN') 
DATABRICKS_BASE_URL = "https://e2-demo-field-eng.cloud.databricks.com/serving-endpoints"
MODEL_NAME = "mas-2e98f22b-endpoint"

@st.cache_resource
def initialize_databricks_client():
    """Initialize the Databricks OpenAI client"""
    try:
        client = OpenAI(
            api_key=DATABRICKS_TOKEN,
            base_url=DATABRICKS_BASE_URL
        )
        return client, True
    except Exception as e:
        st.error(f"Failed to initialize Databricks client: {str(e)}")
        return None, False

def call_databricks_api(client, user_input):
    """Call the Databricks API with user input"""
    try:
        with st.spinner("🤖 Generating response from Databricks AI..."):
            # response = client.chat.completions.create(
            #     model=MODEL_NAME,
            #     messages=[
            #         {
            #             "role": "user",
            #             "content": user_input
            #         }
            #     ]
            # )
            response = client.responses.create(
                model="mas-2e98f22b-endpoint",
                input=[
                    {
                        "role": "user",
                        "content": user_input
                    }
                ]
             )
            
            # Extract the response text
            response_text = text = response.output[0].content[0].text #response.choices[0].message.content
            return response_text, True
            
    except Exception as e:
        st.error(f"API call failed: {str(e)}")
        return None, False

def parse_threat_response(response_text):
    """Parse and structure the threat hunting response"""
    try:
        # Initialize parsed data structure
        parsed_data = {
            "raw_response": response_text,
            "threat_techniques": [],
            "coverage_percentage": None,
            "recommendations": [],
            "mitre_mappings": [],
            "siem_queries": [],
            "key_metrics": {}
        }
        
        # Extract MITRE coverage percentage
        coverage_match = re.search(r'(\d+(?:\.\d+)?)\s*%', response_text)
        if coverage_match:
            parsed_data["coverage_percentage"] = float(coverage_match.group(1))
        
        # Extract MITRE technique IDs
        technique_matches = re.findall(r'T\d{4}(?:\.\d{3})?', response_text)
        parsed_data["mitre_mappings"] = list(set(technique_matches))
        
        # Extract potential SIEM queries (look for common SIEM syntax)
        siem_patterns = [
            r'index=\w+.*',
            r'sourcetype=\w+.*',
            r'EventCode=\d+.*',
            r'SELECT.*FROM.*WHERE.*'
        ]
        
        for pattern in siem_patterns:
            matches = re.findall(pattern, response_text, re.MULTILINE | re.IGNORECASE)
            parsed_data["siem_queries"].extend(matches)
        
        # Extract recommendations (lines starting with common recommendation indicators)
        lines = response_text.split('\n')
        for line in lines:
            line = line.strip()
            if any(line.lower().startswith(indicator) for indicator in 
                   ['recommend', 'suggest', 'should', 'consider', 'implement']):
                parsed_data["recommendations"].append(line)
        
        # Extract key metrics from the response
        metrics_patterns = {
            'techniques_covered': r'(\d+)\s*(?:techniques?|procedures?)\s*covered',
            'data_sources': r'(\d+)\s*(?:data\s*sources?|logs?)',
            'alerts': r'(\d+)\s*(?:alerts?|detections?)',
            'rules': r'(\d+)\s*(?:rules?|signatures?)',
            'Hypothesis': r'(\d+)\s*(?:hypothesis?|threat?)'
        }
        
        for metric_name, pattern in metrics_patterns.items():
            match = re.search(pattern, response_text, re.IGNORECASE)
            if match:
                parsed_data["key_metrics"][metric_name] = int(match.group(1))
        
        return parsed_data
        
    except Exception as e:
        st.error(f"Error parsing response: {str(e)}")
        return {"raw_response": response_text, "error": str(e)}

def display_parsed_response(parsed_data):
    """Display the parsed response in an organized format"""
    
    # Main response card
    st.markdown(f"""
    <div class="response-card">
        <h3>🤖 Databricks AI Response</h3>
        <p><strong>Generated:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Key metrics
    if parsed_data.get("key_metrics") or parsed_data.get("coverage_percentage"):
        st.subheader("📊 Key Metrics")
        cols = st.columns(4)
        
        if parsed_data.get("coverage_percentage"):
            with cols[0]:
                st.metric("MITRE Coverage", f"{parsed_data['coverage_percentage']:.1f}%")
        
        metrics = parsed_data.get("key_metrics", {})
        metric_items = list(metrics.items())
        
        for i, (metric_name, value) in enumerate(metric_items[:3], 1):
            if i < len(cols):
                with cols[i]:
                    st.metric(metric_name.replace('_', ' ').title(), value)
    
    # MITRE ATT&CK Techniques
    if parsed_data.get("mitre_mappings"):
        st.subheader("🎯 MITRE ATT&CK Techniques")
        technique_df = pd.DataFrame({
            "Technique ID": parsed_data["mitre_mappings"],
            "Status": ["Detected" for _ in parsed_data["mitre_mappings"]]
        })
        st.dataframe(technique_df, hide_index=True)
    
    # SIEM Queries
    if parsed_data.get("siem_queries"):
        st.subheader("🔍 Detected SIEM Queries")
        for i, query in enumerate(parsed_data["siem_queries"], 1):
            with st.expander(f"Query {i}"):
                st.code(query, language='sql')
    
    # Recommendations
    if parsed_data.get("recommendations"):
        st.subheader("💡 Recommendations")
        for rec in parsed_data["recommendations"]:
            st.write(f"• {rec}")
    
    # Raw response
    with st.expander("📝 Full Response"):
        st.text_area("Raw API Response", parsed_data["raw_response"], height=300)

def main():
    # Header
    st.markdown('<h1 class="main-header">🎯 Databricks Threat Hunting AI</h1>', unsafe_allow_html=True)
    
    # Initialize client
    client, client_status = initialize_databricks_client()
    
    # API Status indicator
    status_class = "status-connected" if client_status else "status-error"
    status_text = "✅ Connected to Databricks" if client_status else "❌ Connection Failed"
    st.markdown(f'<div class="api-status {status_class}">{status_text}</div>', unsafe_allow_html=True)
    
    if not client_status:
        st.stop()
    
    # Databricks info card
    st.markdown(f"""
    <div class="databricks-card">
        <h3>🔗 Databricks Configuration</h3>
        <p><strong>Endpoint:</strong> {DATABRICKS_BASE_URL}</p>
        <p><strong>Model:</strong> {MODEL_NAME}</p>
        <p><strong>Status:</strong> Ready for threat hunting queries</p>
    </div>
    """, unsafe_allow_html=True)
    
    # Sidebar configuration
    st.sidebar.header("🛠️ Query Configuration")
    
    # Predefined queries
    predefined_queries = {
        "MITRE Coverage Analysis": "Show me Mitre coverage % for our current security controls and detection capabilities",
        "Threat Hunting Hypothesis": "Generate a threat hunting hypothesis for all MITRE gaps in the telemetry",
        "SIEM Query Generation": "Create SIEM queries to detect privilege escalation attempts using service creation",
        "IOC Analysis": "Analyze these IOCs and provide detection strategies: 185.220.101.47, powershell.exe -enc",
        "Custom Query": ""
    }
    
    selected_query_type = st.sidebar.selectbox(
        "Select Query Type",
        list(predefined_queries.keys())
    )
    
    # Query input
    if selected_query_type == "Custom Query":
        user_input = st.sidebar.text_area(
            "Enter your threat hunting question:",
            height=100,
            placeholder="Ask about MITRE coverage, threat detection, SIEM queries, etc."
        )
    else:
        user_input = st.sidebar.text_area(
            "Query (you can modify this):",
            value=predefined_queries[selected_query_type],
            height=100
        )
    
    # Advanced settings
    st.sidebar.subheader("⚙️ Advanced Settings")
    include_siem_queries = st.sidebar.checkbox("Include SIEM Queries", value=True)
    include_mitre_mapping = st.sidebar.checkbox("Include MITRE Mapping", value=True)
    response_detail = st.sidebar.selectbox("Response Detail", ["Standard", "Detailed", "Technical"])
    
    # Modify query based on settings
    if include_siem_queries and "SIEM" not in user_input:
        user_input += " Include relevant SIEM queries."
    
    if include_mitre_mapping and "MITRE" not in user_input:
        user_input += " Map to MITRE ATT&CK framework."
    
    if response_detail == "Detailed":
        user_input += " Provide detailed explanations."
    elif response_detail == "Technical":
        user_input += " Focus on technical implementation details."
    
    # Main content area
    col1, col2, col3 = st.columns([1, 2, 1])
    
    with col2:
        # Generate button
        if st.button("🚀 Query Databricks AI", type="primary", disabled=not user_input.strip()):
            if user_input.strip():
                # Store query history
                if 'query_history' not in st.session_state:
                    st.session_state.query_history = []
                
                # Call API
                response_text, success = call_databricks_api(client, user_input)
                
                if success and response_text:
                    # Parse the response
                    parsed_data = parse_threat_response(response_text)
                    
                    # Store in session state
                    query_record = {
                        "timestamp": datetime.now(),
                        "query": user_input,
                        "response": response_text,
                        "parsed_data": parsed_data
                    }
                    st.session_state.query_history.insert(0, query_record)
                    
                    st.success("✅ Response generated successfully!")
                else:
                    st.error("❌ Failed to get response from Databricks AI")
            else:
                st.warning("⚠️ Please enter a query first")
    
    # Display results
    if 'query_history' in st.session_state and st.session_state.query_history:
        st.header("📋 Query Results")
        
        # Tabs for different views
        tab1, tab2, tab3 = st.tabs(["📊 Parsed Analysis", "📝 Raw Response", "📚 Query History"])
        
        with tab1:
            latest_result = st.session_state.query_history[0]
            display_parsed_response(latest_result["parsed_data"])
        
        with tab2:
            latest_result = st.session_state.query_history[0]
            st.subheader("🤖 Raw API Response")
            st.text_area(
                "Full Response",
                latest_result["response"],
                height=400,
                key="raw_response_display"
            )
            
            # Download button
            st.download_button(
                label="📥 Download Response",
                data=latest_result["response"],
                file_name=f"databricks_response_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
                mime="text/plain"
            )
        
        with tab3:
            st.subheader("📚 Previous Queries")
            for i, record in enumerate(st.session_state.query_history[:5]):  # Show last 5 queries
                with st.expander(f"Query {i+1} - {record['timestamp'].strftime('%H:%M:%S')}"):
                    st.write("**Query:**", record["query"])
                    st.write("**Response Preview:**", record["response"][:200] + "..." if len(record["response"]) > 200 else record["response"])
                    
                    if st.button(f"View Full Response", key=f"view_{i}"):
                        st.session_state.selected_history = i
    
    # Example queries section
    st.markdown("---")
    with st.expander("💡 Example Queries"):
        st.markdown("""
        **MITRE Coverage Analysis:**
        - "Show me MITRE coverage % for our current detection rules"
        - "What MITRE techniques are we missing coverage for?"
        
        **Threat Hunting:**
        - "Generate threat hunting hypothesis for data exfiltration"
        - "Create hunting queries for living off the land attacks"
        
        **SIEM Development:**
        - "Generate SIEM rules for detecting WMI lateral movement"
        - "Create detection logic for PowerShell-based attacks"
        
        **IOC Analysis:**
        - "Analyze these suspicious domains and create detection strategies"
        - "Generate hunt queries for these file hashes"
        """)
    
    # Clear history button
    if st.sidebar.button("🗑️ Clear Query History"):
        if 'query_history' in st.session_state:
            st.session_state.query_history = []
        st.rerun()

if __name__ == "__main__":
    main()