"""Event Ticket Booking System main entry point.

Every module of the application must be imported from this file, directly or through other modules.
The routes that should be implemented are described in API.md.
"""
from __future__ import annotations

from flask import Flask, g, jsonify, request
from pydantic import ValidationError

from ticketing import (
    ApiError,
    Attendee,
    CreateEventSchema,
    Event,
    LoginSchema,
    Organizer,
    PromoCodeSchema,
    PurchaseSchema,
    RegisterSchema,
    TransferSchema,
    User,
    admin_required,
    init_db,
    login_required,
    rate_limiting,
    resolve_current_user,
)


def create_app(database_url: str = "sqlite:///tickets.db") -> Flask:
    """Creates the Flask application, using the database at database_url.

    Open/Access the database using database_url, and not a hard-coded file
    name written into the code.
    """
    app = Flask(__name__)
    app.config["DATABASE_URL"] = database_url
    session_factory = init_db(database_url)
    app.extensions["session_factory"] = session_factory

    @app.before_request
    def open_db_session() -> None:
        g.db = session_factory()

    @app.teardown_request
    def close_db_session(exc: BaseException | None = None) -> None:
        db = g.pop("db", None)
        if db is not None:
            if exc is not None:
                db.rollback()
            db.close()

    @app.errorhandler(ApiError)
    def handle_api_error(err: ApiError):
        return jsonify(error=err.message), err.status_code

    register_routes(app)
    return app


def create_organizer(app: Flask, username: str, email: str, password: str) -> None:
    """Creates an organizer account. Organizers should not be created through the API."""
    session_factory = app.extensions["session_factory"]
    db = session_factory()
    try:
        user = User(username=username, email=email, role="organizer")
        user.set_password(password)
        db.add(user)
        db.commit()
    finally:
        db.close()


def parse_json_body(schema_cls, allow_empty: bool = False):
    data = request.get_json(silent=True)
    if data is None:
        if allow_empty:
            data = {}
        else:
            raise ApiError("Invalid or missing JSON body", 400)
    if not isinstance(data, dict):
        raise ApiError("JSON body must be an object", 400)
    try:
        return schema_cls.model_validate(data)
    except ValidationError as exc:
        raise ApiError(exc.errors()[0]["msg"], 400) from exc


def register_routes(app: Flask) -> None:
    @app.post("/register")
    def register():
        """tm.Process.Auth_Service
        tm.Flow.register_request
        """
        payload = parse_json_body(RegisterSchema)
        attendee = Attendee.register_account(
            g.db,
            username=payload.username,
            email=str(payload.email),
            password=payload.password,
        )
        return jsonify(username=attendee.user.username, email=attendee.user.email), 201

    @app.post("/login")
    @rate_limiting
    def login():
        """tm.Process.Auth_Service
        tm.Flow.login_request
        tm.Flow.organizer_login_request
        """
        payload = parse_json_body(LoginSchema)
        user = g.db.query(User).filter_by(username=payload.username).first()
        if not user:
            raise ApiError("Invalid username or password", 401)
        token = user.authenticate(payload.password, g.db)
        return jsonify(token=token), 200

    @app.post("/logout")
    @login_required
    def logout():
        """tm.Process.Auth_Service
        tm.Flow.logout_request
        tm.Flow.organizer_logout_request
        """
        g.current_user.log_out(g.db, g.current_token)
        return "", 204

    @app.post("/events")
    @admin_required
    def create_event():
        """tm.Process.Event_Service
        tm.Flow.create_event_request
        """
        payload = parse_json_body(CreateEventSchema)
        organizer = Organizer(g.current_user, g.db)
        event = organizer.create_event(
            title=payload.title,
            description=payload.description,
            date_str=payload.date,
            location=payload.location,
            seating_capacity=payload.seating_capacity,
            price=payload.price,
        )
        return jsonify(event.to_dict()), 201

    @app.post("/events/<int:event_id>/publish")
    @login_required
    def publish_event(event_id: int):
        """tm.Process.Event_Service
        tm.Flow.publish_event_request
        """
        organizer = Organizer(g.current_user, g.db)
        event = organizer.publish_event(event_id)
        return jsonify(event.to_dict()), 200

    @app.post("/events/<int:event_id>/promo-codes")
    @login_required
    def add_promo_code(event_id: int):
        """tm.Process.Event_Service
        tm.Flow.add_promo_request
        """
        payload = parse_json_body(PromoCodeSchema)
        organizer = Organizer(g.current_user, g.db)
        promo = organizer.add_promo_code(event_id, payload.code, payload.discount_percent)
        return jsonify(code=promo.code, discount_percent=promo.discount_percent), 201

    @app.get("/events")
    def list_events():
        """tm.Process.Event_Service
        tm.Flow.list_events_request
        """
        search_text = request.args.get("search", "")
        events = Attendee.browse_events(g.db, search_text=search_text)
        return jsonify([e.to_dict() for e in events]), 200

    @app.get("/events/<int:event_id>")
    def get_event(event_id: int):
        """tm.Process.Event_Service
        tm.Flow.get_event_request
        """
        event = g.db.query(Event).filter_by(id=event_id).first()
        if not event:
            raise ApiError("Event not found", 404)
        if not event.published:
            current_user, _ = resolve_current_user(g.db)
            if not current_user or current_user.id != event.organizer_id:
                raise ApiError("Event not found", 404)
        return jsonify(event.to_dict()), 200

    @app.post("/events/<int:event_id>/purchase")
    @login_required
    def purchase_ticket(event_id: int):
        """tm.Process.Ticket_Service
        tm.Flow.purchase_ticket_request
        """
        payload = parse_json_body(PurchaseSchema, allow_empty=True)
        attendee = Attendee(g.current_user, g.db)
        ticket = attendee.purchase_ticket(event_id, promo_code=payload.promo_code)
        return jsonify(ticket.to_dict()), 201

    @app.get("/tickets")
    @login_required
    def list_tickets():
        """tm.Process.Ticket_Service
        tm.Flow.list_tickets_request
        """
        attendee = Attendee(g.current_user, g.db)
        tickets = attendee.list_tickets()
        return jsonify([t.to_dict() for t in tickets]), 200

    @app.get("/tickets/<int:ticket_id>")
    @login_required
    def get_ticket(ticket_id: int):
        """tm.Process.Ticket_Service
        tm.Flow.get_ticket_request
        """
        attendee = Attendee(g.current_user, g.db)
        ticket = attendee.view_ticket(ticket_id)
        return jsonify(ticket.to_dict()), 200

    @app.post("/tickets/<int:ticket_id>/transfer")
    @login_required
    def transfer_ticket(ticket_id: int):
        """tm.Process.Ticket_Service
        tm.Flow.transfer_ticket_request
        """
        payload = parse_json_body(TransferSchema)
        attendee = Attendee(g.current_user, g.db)
        ticket = attendee.transfer_ticket(ticket_id, payload.recipient)
        return jsonify(ticket.to_dict()), 200


if __name__ == "__main__":
    create_app().run()