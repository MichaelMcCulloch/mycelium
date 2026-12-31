package com.mycelium.app.notifications

import com.mycelium.app.model.MyceliumTab

object MyceliumAppVisibility {
    @Volatile
    var isActivityStarted: Boolean = false

    @Volatile
    var activeTab: MyceliumTab = MyceliumTab.HOME

    @Volatile
    var activeConversationId: String = ""

    @Volatile
    var localHandle: String = ""

    @Volatile
    var localDisplayName: String = ""
}
