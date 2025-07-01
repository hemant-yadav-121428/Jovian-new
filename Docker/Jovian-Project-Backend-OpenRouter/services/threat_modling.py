from pathlib import Path
from flask import Flask, request, jsonify
import json
import uuid
import os
from datetime import datetime
from utils.config import Config
from models import db, Info, Threat, ThreatDiagram, Actor, InfoActor
from threatmodling.yaml_handler import YAMLDataHandler
from threatmodling.threat_modeling import ThreatModeling
from threatmodling.print_manager import PrintManager
from threatmodling.diagram_generator import read_yaml, generate_diagrams
from sqlalchemy.exc import SQLAlchemyError, IntegrityError, OperationalError
from typing import Tuple, Union
from PIL import Image
import io

app = Flask(__name__)


def compress_png_lossless(input_path: str) -> bytes:
    """Compress PNG image losslessly using Pillow."""
    img = Image.open(input_path)
    buffer = io.BytesIO()
    img.save(buffer, format='PNG', optimize=True)
    return buffer.getvalue()


# Save the threats information to the database
def save_threats_to_db(threat_analysis_json: str, project_name: str, service_name: str, scan_id: uuid.UUID, info_id: uuid.UUID, actor_id_uuid: uuid.UUID) -> Union[bool, Tuple[bool, str]]:
    """
    Saves threat information to the database.
 
    Args:
        threat_analysis_json (str): The JSON data containing threat information.
        project_name (str): The name of the project.
        service_name (str): The name of the service.
        scan_id (UUID): The scan ID.
        info_id (UUID): The info ID.
    """
    session = db.session
    try:

        # Save threats
        save_threats(session, threat_analysis_json, info_id, scan_id)
 
        session.commit()
    except IntegrityError as ie:
        session.rollback()
        Config.logger.info(f"IntegrityError saving threats to the database: {str(ie)}")
        return False, f"IntegrityError saving threats to the database: {str(ie)}"
    except OperationalError as oe:
        session.rollback()
        Config.logger.error(f"Operational Error saving threats to the database: {str(oe)}")
        return False, f"Operational Error saving threats to the database: {str(oe)}"
    except SQLAlchemyError as soe:
        session.rollback()
        Config.logger.error(f"SQLAlchemyError saving threats to the database: {str(soe)}")
        return False, f"SQLAlchemyError saving threats to the database: {str(soe)}"
    except Exception as e:
        session.rollback()
        Config.logger.error(f"Unexpected Error saving threats to the database: {str(e)}")
        return False, f"Unexpected Error saving threats to the database: {str(e)}"
    finally:
        session.close()

 
def save_diagram(info_id: uuid.UUID) -> Union[bool, Tuple[bool, str]]:
    """
    Saves the diagrams to the database.
 
    Args:
        info_id (UUID): The info ID.
    """
    session = db.session
    try:
        data_flow_diagram_path = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'data_flow_diagram.png')
        sequence_diagram_path = os.path.join(Config.DIAGRAM_OUTPUT_DIR, 'sequence_diagram.png')
    

        # Debug: Check file paths

        Config.logger.info(f"Data Flow Diagram Path: {data_flow_diagram_path}")

        Config.logger.info(f"Sequence Diagram Path: {sequence_diagram_path}")
 
        threat_diagram = ThreatDiagram(

            id=uuid.uuid4(),

            info_id=info_id,

        )
 
        if os.path.exists(data_flow_diagram_path):
            data_flow_diagram = compress_png_lossless(data_flow_diagram_path)
            Config.logger.info(f"Compressed Data Flow Diagram Bytes: {len(data_flow_diagram)} bytes")
            threat_diagram.flow_diagram = data_flow_diagram

            Config.logger.info(f"Adding FlowDiagram to ThreatDiagram: {threat_diagram.flow_diagram[:100]}...")  # Print first 100 chars
        else:
            Config.logger.warning(f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}")
            return False, f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}"


        if os.path.exists(sequence_diagram_path):
            sequence_diagram = compress_png_lossless(sequence_diagram_path)
            Config.logger.info(f"Compressed Sequence Diagram Bytes: {len(sequence_diagram)} bytes")
            threat_diagram.sequence_diagram = sequence_diagram
        else:
            Config.logger.warning(f"Sequence Diagram file does not exist at path: {sequence_diagram_path}")
            return False, f"Sequence Diagram file does not exist at path: {sequence_diagram_path}"


        # Debug: Check ThreatDiagram object before adding to session

        Config.logger.info(f"ThreatDiagram Object: {threat_diagram}")
 
        session.add(threat_diagram)

        session.commit()

        Config.logger.info("ThreatDiagram committed to the database successfully.")

    except IntegrityError as ie:

        session.rollback()

        Config.logger.error(f"IntegrityError to saving ThreatDiagram: {str(ie)}")

        return False, f"IntegrityError to saving ThreatDiagram: {str(ie)}"

    except OperationalError as oe:

        session.rollback()

        Config.logger.error(f"Operational Error to saving ThreatDiagram: {str(oe)}")

        return False, f"Operational Error to saving ThreatDiagram: {str(oe)}"

    except SQLAlchemyError as soe:

        session.rollback()

        Config.logger.error(f"SQLAlchemyError saving ThreatDiagram: {str(soe)}")

        return False, f"SQLAlchemyError saving ThreatDiagram: {str(soe)}"

    except Exception as e:

        session.rollback()

        Config.logger.error(f"Unexpected error saving ThreatDiagram: {str(e)}")

        return False, f"Unexpected error saving ThreatDiagram: {str(e)}"

    finally:

        session.close()
 
def save_threats(session, threat_analysis_json: str, info_id: uuid.UUID, scan_id: uuid.UUID) -> Union[bool, Tuple[bool, str]]:

    """

    Saves threat information to the database.
 
    Args:

        session (Session): The SQLAlchemy session.

        threat_analysis_json (str): The JSON data containing threat information.

        info_id (UUID): The info ID.

        scan_id (UUID): The scan ID.

    """

    try:

        threats = json.loads(threat_analysis_json).get('threats', [])

        for threat in threats:

            db_threat = Threat(

                id=uuid.uuid4(),

                info_id=info_id,

                name=threat['title'],

                scan_date=datetime.now(),

                scan_id=scan_id,

                threat_title=threat['title'],

                threat_description=threat['description'],

                categories=", ".join(threat['categories']),

                remediation=threat['remediation'],

                threat_date=datetime.now(),

                justification='',

                risk=threat['risk'],

                is_updated=False,

                is_deleted=False,

                status='notstarted'

            )

            Config.logger.info(f"Inserting new Threat: {db_threat}")

            session.add(db_threat)

    except IntegrityError as ie:

        session.rollback()

        Config.logger.error(f"IntegrityError to saving Threat: {str(ie)}")

        return False, f"IntegrityError to saving Threat: {str(ie)}"

    except OperationalError as oe:

        session.rollback()

        Config.logger.error(f"Operational Error to saving Threat: {str(oe)}")

        return False, f"Operational Error to saving Threat: {str(oe)}"

    except SQLAlchemyError as soe:

        session.rollback()

        Config.logger.error(f"SQLAlchemyError saving Threat: {str(soe)}")

        return False, f"SQLAlchemyError saving Threat: {str(soe)}"

    except Exception as e:

        session.rollback()

        Config.logger.error(f"Error saving Threat: {str(e)}")

        return False, f"Error saving Threat: {str(e)}"

def log(message: str) -> None:

    """

    Logs a message if debug mode is enabled.
 
    Args:

        message (str): The message to log.

    """

    if Config.DEBUG:

        print(f"[DEBUG] {message}")
 
def _set_info_status_failed(info_id):
    """Set Info.status to 'failed' in the database."""
    session = db.session
    try:
        info = session.query(Info).filter_by(id=str(info_id)).first()
        if info:
            info.status = 'failed'
            session.commit()
            Config.logger.info(f"Set Info {info_id} status to 'failed'")
    except Exception as e:
        session.rollback()
        Config.logger.error(f"Failed to set Info status to 'failed': {str(e)}")
    finally:
        session.close()

def main(yaml_file: str, info_id: str = None, actor_id:str =None, debug: bool = False) -> dict:
    """
    Main function to generate a threat modeling report from a YAML file.

    Args:
        yaml_file (str): Path to the YAML file.
        info_id (str): Info ID to update status.
        debug (bool): Enable debug logging.

    Returns:
        dict: Result of the operation.
    """
    try:
        Config.DEBUG = debug

        # ------------------------------------------

        valid, service_info, message = YAMLDataHandler.load_and_validate_yaml_file(yaml_file)
        if not valid:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": message}

        service_name = service_info.get('Description', {}).get('Name', 'Report')
        Config.set_output_file(service_name)
        # --- Update Info status to 'inprogress' ---
        if info_id:
            session = db.session
            try:
                info = session.query(Info).filter_by(id=str(info_id)).first()
                if info:
                    print(f"service_name: {service_name}")
                    info.name = service_name
                    info.status = 'inprogress'
                    session.commit()
                    Config.logger.info(f"Updated Info {info_id} status to 'inprogress'")
            except Exception as e:
                session.rollback()
                Config.logger.error(f"Failed to update Info status to inprogress: {str(e)}")
            finally:
                session.close()

        scan_id = uuid.uuid4()
        # Use provided info_id or generate a new one if not provided
        if info_id is None:
            info_id = uuid.uuid4()
        else:
            info_id = uuid.UUID(str(info_id))

        PrintManager.print_progress(yaml_file)
        threat_modeling = ThreatModeling(json.dumps(service_info, indent=2))
        threat_analysis_result = threat_modeling.generate_threat_modeling()

        if isinstance(threat_analysis_result, Tuple):
            status, threat_analysis_json = threat_analysis_result
        else:
            threat_analysis_json = threat_analysis_result

        Config.logger.info(f"Threat Analysis JSON: {threat_analysis_json}")

        try:
            threat_data = json.loads(threat_analysis_json)
        except json.JSONDecodeError as e:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": f"Error parsing threat analysis JSON: {str(e)}"}

        actor_id_uuid = uuid.UUID(str(actor_id))

        save_threats_to_db(threat_analysis_json, service_name, service_name, scan_id, info_id, actor_id_uuid)
        Config.logger.info(f"Threats saved to database for Info ID: {info_id}")

        success, data = read_yaml(yaml_file)
        if not success:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": data}

        success, message = generate_diagrams(data, threat_data)
        if not success:
            if info_id:
                _set_info_status_failed(info_id)
            return {"success": False, "message": message}

        save_diagram(info_id)
        PrintManager.print_completion()

        # --- Update Info status to 'completed' ---
        session = db.session
        try:
            info = session.query(Info).filter_by(id=str(info_id)).first()
            if info:
                info.status = 'completed'
                session.commit()
                Config.logger.info(f"Updated Info {info_id} status to 'completed'")
        except Exception as e:
            session.rollback()
            Config.logger.error(f"Failed to update Info status to completed: {str(e)}")
        finally:
            session.close()
        # -----------------------------------------

        return {"success": True, "message": "Threat modeling completed successfully."}

    except Exception as e:
        Config.logger.error(f"Unexpected error: {str(e)}")
        if info_id:
            _set_info_status_failed(info_id)
        return {"success": False, "message": f"Unexpected error: {str(e)}"}
    finally:
        # Delete folder output
        import shutil
        base_dir = Path(os.path.abspath(__file__)).parent.parent
       
        output_dir = os.path.join(base_dir, "output")
        try:
            if os.path.exists(output_dir):
                shutil.rmtree(output_dir)
                Config.logger.info(f"Deleted directory: {output_dir}")
            else:
                Config.logger.info(f"Directory does not exist: {output_dir}")
        except Exception as e:
            Config.logger.error(f"Failed to delete directory {output_dir}: {e}")
        reports_dir = os.path.join(base_dir, "reports")
       
        # Delete folder reports
        try:
            if os.path.exists(reports_dir):
                shutil.rmtree(reports_dir)
                Config.logger.info(f"Deleted directory: {reports_dir}")
            else:
                Config.logger.info(f"Directory does not exist: {reports_dir}")
        except Exception as e:
            Config.logger.error(f"Failed to delete directory {reports_dir}: {e}")
    
