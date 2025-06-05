from flask import Flask, request, jsonify
import json
import uuid
import re
import os
from datetime import datetime
from config import Config
from models import db, Info, Threat, ThreatDiagram, Actor, InfoActor
from threatmodling.yaml_handler import YAMLDataHandler
from threatmodling.threat_modeling import ThreatModeling
from threatmodling.print_manager import PrintManager
from threatmodling.diagram_generator import read_yaml, generate_diagrams
from sqlalchemy.exc import SQLAlchemyError, IntegrityError, OperationalError
from typing import Tuple, Union, Any

app = Flask(__name__)

# Save the threats information to the database
def save_threats_to_db(threat_analysis_json: str, project_name: str, service_name: str, scan_id: uuid.UUID, info_id: uuid.UUID) -> Union[bool, Tuple[bool, str]]:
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
        # Save basic info
        save_info(session, project_name, service_name, scan_id, info_id)
 
        # Fetch the default actor
        default_actor = session.query(Actor).filter_by(name='AI-ThreatModeling').first()
        if not default_actor:
            Config.logger.error("Default actor 'AI-ThreatModeling' not found.")
            return False, f"Default actor 'AI-ThreatModeling' not found"
 
        # Save actor info
        save_actorinfo(session, info_id, default_actor.id)
 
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
 
def save_info(session, project_name: str, service_name: str, scan_id: uuid.UUID, info_id: uuid.UUID) -> Union[bool, Tuple[bool, str]]:
    """
    Saves basic information about the project and scan to the database.
 
    Args:
        session (Session): The SQLAlchemy session.
        project_name (str): The name of the project.
        service_name (str): The name of the service.
        scan_id (UUID): The scan ID.
        info_id (UUID): The info ID.
    """
    try:
        info = Info(
            id=info_id,
            name=project_name,
            repo_name=service_name,
            scan_date=datetime.now(),
            is_updated=False,
            is_deleted=False,
            status='notstarted'
        )
        Config.logger.info(f"Inserting new Info: {info}")
        session.add(info)
    except IntegrityError as ie:
        session.rollback()
        Config.logger.error(f"IntegrityError to saving Info: {str(ie)}")
        return False, f"IntegrityError to saving Info: {str(ie)}"
    except OperationalError as oe:
        session.rollback()
        Config.logger.error(f"Operational Error to saving Info: {str(oe)}")
        return False, f"Operational Error to saving Info: {str(oe)}"
    except SQLAlchemyError as soe:
        session.rollback()
        Config.logger.error(f"SQLAlchemyError saving Info: {str(soe)}")
        return False, f"SQLAlchemyError saving Info: {str(soe)}"
    except Exception as e:
        Config.logger.error(f"Unexpected Error saving Info: {str(e)}")
        return False, f"Unexpected Error saving Info: {str(e)}"
 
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

            with open(data_flow_diagram_path, 'rb') as file:

                data_flow_diagram = file.read()

            # Debug: Check file reading

            Config.logger.info(f"Data Flow Diagram Bytes: {data_flow_diagram[:100]}...")  # Print first 100 bytes

            hex_flow_diagram = data_flow_diagram.hex()

            threat_diagram.flow_diagram = hex_flow_diagram

            Config.logger.info(f"Adding FlowDiagram to ThreatDiagram: {threat_diagram.flow_diagram[:100]}...")  # Print first 100 chars

        else:

            Config.logger.warning(f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}")

            return False, f"Data Flow Diagram file does not exist at path: {data_flow_diagram_path}"
 
        if os.path.exists(sequence_diagram_path):

            with open(sequence_diagram_path, 'rb') as file:

                sequence_diagram = file.read()

            # Debug: Check file reading

            Config.logger.info(f"Sequence Diagram Bytes: {sequence_diagram[:100]}...")  # Print first 100 bytes

            hex_sequence_diagram = sequence_diagram.hex()

            threat_diagram.sequence_diagram = hex_sequence_diagram

            Config.logger.info(f"Adding SequenceDiagram to ThreatDiagram: {threat_diagram.sequence_diagram[:100]}...")  # Print first 100 chars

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

def save_actorinfo(session, info_id: uuid.UUID, actor_id: uuid.UUID) -> Union[bool, Tuple[bool, str]]:

    """

    Saves actor information to the database.
 
    Args:

        session (Session): The SQLAlchemy session.

        info_id (UUID): The info ID.

        actor_id (UUID): The actor ID.

    """

    try:

        info_actor = InfoActor(

            id=uuid.uuid4(),

            info_id=info_id,

            actor_id=actor_id,

            is_updated=False,

            updated_on=datetime.now(),

            comment='Please provide comment'

        )

        Config.logger.info(f"Inserting new InfoActor: {info_actor}")

        session.add(info_actor)

    except IntegrityError as ie:

        session.rollback()

        Config.logger.error(f"IntegrityError to saving InfoActor: {str(ie)}")

        return False, f"IntegrityError to saving InfoActor: {str(ie)}"

    except OperationalError as oe:

        session.rollback()

        Config.logger.error(f"Operational Error to saving InfoActor: {str(oe)}")

        return False, f"Operational Error to saving InfoActor: {str(oe)}"

    except SQLAlchemyError as soe:

        session.rollback()

        Config.logger.error(f"SQLAlchemyError saving InfoActor: {str(soe)}")

        return False, f"SQLAlchemyError saving InfoActor: {str(soe)}"

    except Exception as e:

        session.rollback()

        Config.logger.error(f"Unexpected Error saving InfoActor: {str(e)}")

        return False, f"Unexpected Error saving InfoActor: {str(soe)}"
 

def log(message: str) -> None:

    """

    Logs a message if debug mode is enabled.
 
    Args:

        message (str): The message to log.

    """

    if Config.DEBUG:

        print(f"[DEBUG] {message}")
 
def main(yaml_file: str, info_id: str = None, debug: bool = False) -> dict:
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

        # --- Update Info status to 'inprogress' ---
        if info_id:
            session = db.session
            try:
                info = session.query(Info).filter_by(id=str(info_id)).first()
                if info:
                    info.status = 'inprogress'
                    session.commit()
                    Config.logger.info(f"Updated Info {info_id} status to 'inprogress'")
            except Exception as e:
                session.rollback()
                Config.logger.error(f"Failed to update Info status to inprogress: {str(e)}")
            finally:
                session.close()
        # ------------------------------------------

        valid, service_info, message = YAMLDataHandler.load_and_validate_yaml_file(yaml_file)
        if not valid:
            return {"success": False, "message": message}

        service_name = service_info.get('Description', {}).get('Name', 'Report')
        Config.set_output_file(service_name)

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
            return {"success": False, "message": f"Error parsing threat analysis JSON: {str(e)}"}


        save_threats_to_db(threat_analysis_json, service_name, service_name, scan_id, info_id)

        success, data = read_yaml(yaml_file)
        if not success:
            return {"success": False, "message": data}

        success, message = generate_diagrams(data, threat_data)
        if not success:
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
        return {"success": False, "message": f"Unexpected error: {str(e)}"}
