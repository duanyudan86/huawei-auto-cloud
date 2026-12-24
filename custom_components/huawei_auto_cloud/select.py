"""Seat heating and ventilation level selectors."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN
from .coordinator import HuaweiAutoCloudCoordinator
from .models import vehicle_device_info
from .specs import SeatPosition

_LEVELS = ("off", "low", "medium", "high")
_LEVEL_VALUES = {option: index for index, option in enumerate(_LEVELS)}
_SEAT_KEYS = {
    SeatPosition.DRIVER: "leftFront",
    SeatPosition.PASSENGER: "rightFront",
    SeatPosition.REAR_LEFT: "leftBack",
    SeatPosition.REAR_RIGHT: "rightBack",
    SeatPosition.REAR_CENTER: "midBack",
}
_POSITION_NAMES = {
    SeatPosition.DRIVER: "driver",
    SeatPosition.PASSENGER: "passenger",
    SeatPosition.REAR_LEFT: "rear_left",
    SeatPosition.REAR_RIGHT: "rear_right",
    SeatPosition.REAR_CENTER: "rear_center",
}


async def async_setup_entry(hass, entry, async_add_entities) -> None:
    coordinator: HuaweiAutoCloudCoordinator = hass.data[DOMAIN][entry.entry_id]["coordinator"]
    entities = []
    for route_id, route in coordinator.routes.items():
        spec = coordinator.vehicle_specs.get(route_id)
        if spec is None:
            continue
        vehicle = coordinator.vehicles[route_id]
        for position in SeatPosition:
            if spec.supports_seat_heat(position):
                entities.append(SeatComfortSelect(coordinator, route_id, vehicle, route, position, "heat"))
            if spec.supports_seat_vent(position):
                entities.append(SeatComfortSelect(coordinator, route_id, vehicle, route, position, "vent"))
    async_add_entities(entities)


class SeatComfortSelect(CoordinatorEntity[HuaweiAutoCloudCoordinator], SelectEntity):
    _attr_has_entity_name = True
    _attr_options = list(_LEVELS)

    def __init__(self, coordinator, route_id, vehicle, route, position: SeatPosition, kind: str) -> None:
        super().__init__(coordinator)
        self._route_id = route_id
        self._position = position
        self._kind = kind
        self._attr_unique_id = f"{route.route_id}_seat_{kind}_{position.value}"
        self._attr_translation_key = f"seat_{kind}_{_POSITION_NAMES[position]}"
        self._attr_device_info = vehicle_device_info(vehicle, route)

    @property
    def available(self) -> bool:
        return super().available and self.coordinator.is_route_controllable(self._route_id)

    @property
    def current_option(self) -> str | None:
        data = self.coordinator.data.get(self._route_id, {}) if self.coordinator.data else {}
        seat = data.get("seat") if isinstance(data, dict) else None
        state = seat.get(_SEAT_KEYS[self._position]) if isinstance(seat, dict) else None
        if not isinstance(state, dict):
            return "off"
        level = state.get("level")
        active_key = "heatStatus" if self._kind == "heat" else "ventStatus"
        status = state.get(active_key)
        active = status in {1, 2, 3, "1", "2", "3", True}
        if status is None:
            active = state.get("mode") == (1 if self._kind == "heat" else 2)
        if not active or level not in {1, 2, 3, "1", "2", "3"}:
            return "off"
        return _LEVELS[int(level)]

    async def async_select_option(self, option: str) -> None:
        if option not in _LEVEL_VALUES:
            raise ValueError("unsupported seat level")
        level = _LEVEL_VALUES[option]
        if self._kind == "heat":
            await self.coordinator.async_control_seat_heat(self._route_id, self._position, level=level)
        else:
            await self.coordinator.async_control_seat_vent(self._route_id, self._position, level=level)
