"""Example drop-in Python tool registered via ``config/tools.yaml``."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from localshield.auth.base import UserContext
from localshield.tools.base import BaseTool

_HOLIDAYS = {
    "US": [
        "2026-01-01 New Year's Day",
        "2026-07-04 Independence Day",
        "2026-11-26 Thanksgiving",
        "2026-12-25 Christmas Day",
    ],
    "EU": [
        "2026-01-01 New Year's Day",
        "2026-05-01 Labour Day",
        "2026-12-25 Christmas Day",
    ],
}


class HolidayInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    region: str = Field(default="US", description="Company region code: US or EU")


class HolidayOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    region: str
    holidays: list[str]
    requested_by: str


class CompanyHolidayCalendarTool(BaseTool):
    name = "company_holiday_calendar"
    description = "Returns official company holidays for a given region (US or EU)."
    input_schema = HolidayInput
    output_schema = HolidayOutput

    async def execute(self, args: BaseModel, user: UserContext) -> HolidayOutput:
        assert isinstance(args, HolidayInput)
        region = args.region.upper()
        return HolidayOutput(
            region=region,
            holidays=_HOLIDAYS.get(region, _HOLIDAYS["US"]),
            requested_by=user.user_id,
        )


TOOLS = [CompanyHolidayCalendarTool()]
