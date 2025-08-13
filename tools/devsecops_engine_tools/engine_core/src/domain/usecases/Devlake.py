from sqlalchemy import create_engine, Column, String, DateTime, JSON, Integer, PrimaryKeyConstraint
from sqlalchemy.orm import declarative_base, sessionmaker
import os
import json

Base = declarative_base()

class EngineTools(Base):
    __tablename__ = 'EngineTools'
    id = Column(String, nullable=False)
    date = Column(DateTime, nullable=False)
    component = Column(String, nullable=False)
    stage = Column(String, nullable=False)
    check_type = Column(String, nullable=False)
    environment = Column(String, nullable=False)
    events = Column(JSON, nullable=False)
    scan_result = Column(JSON, nullable=False)
    status = Column(String, nullable=False)
    thresholdLow = Column(Integer, nullable=False)
    thresholdMedium = Column(Integer, nullable=False)
    thresholdHigh = Column(Integer, nullable=False)
    thresholdCritical = Column(Integer, nullable=False)
    findings_excluded = Column(JSON, nullable=False)

    __table_args__ = (
        PrimaryKeyConstraint('id', 'check_type'),
    )

def insert_json_to_devlake(json_path):
    try:
        db_url = os.getenv('mysqlroute')

        with open(json_path, 'r') as file:
            data = json.load(file)

        engine = create_engine(db_url)
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        session = Session()

        vulnerabilities = data['scan_result'].get('vulnerabilities', {})
        status = vulnerabilities.get('status', 'passed') if vulnerabilities else 'passed'

        artifact = session.query(EngineTools).filter_by(id=data['id'], check_type=data['check_type']).first()

        if artifact:
            artifact.date = data['date']
            artifact.component = data['component']
            artifact.stage = data['stage']
            artifact.check_type = data['check_type']
            artifact.environment = data['environment']
            artifact.events = data['events']
            artifact.scan_result = data['scan_result']
            artifact.status = status
            artifact.thresholdLow = vulnerabilities.get('threshold', {}).get('low', None)
            artifact.thresholdMedium = vulnerabilities.get('threshold', {}).get('medium', None)
            artifact.thresholdHigh = vulnerabilities.get('threshold', {}).get('high', None)
            artifact.thresholdCritical = vulnerabilities.get('threshold', {}).get('critical', None)
            artifact.findings_excluded = data['scan_result'].get('findings_excluded', None)
        else:
            artifact = EngineTools(
                id=data['id'],
                date=data['date'],
                component=data['component'],
                stage=data['stage'],
                check_type=data['check_type'],
                environment=data['environment'],
                events=data['events'],
                scan_result=data['scan_result'],
                status=status,
                thresholdLow=vulnerabilities.get('threshold', {}).get('low', None),
                thresholdMedium=vulnerabilities.get('threshold', {}).get('medium', None),
                thresholdHigh=vulnerabilities.get('threshold', {}).get('high', None),
                thresholdCritical=vulnerabilities.get('threshold', {}).get('critical', None),
                findings_excluded=data['scan_result'].get('findings_excluded', None)
            )
            session.add(artifact)

        session.commit()
        session.close()
        print('Results stored in Devlake')
    except Exception as e:
        print('Error storing results in Devlake:', e)